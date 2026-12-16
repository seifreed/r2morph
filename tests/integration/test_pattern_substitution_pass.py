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
import struct
import sys
from io import StringIO
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core import randomness
from tests.utils.assertions import expect
from tests.utils.field_names import MUTATION_NAME_KEY

if importlib.util.find_spec("r2pipe") is None:
    pytest.skip("r2pipe not installed", allow_module_level=True)
if importlib.util.find_spec("yaml") is None:
    pytest.skip("pyyaml not installed", allow_module_level=True)

from r2morph import MorphEngine
from r2morph.core.binary import Binary
from r2morph.core.engine_run import EngineRunOptions
from r2morph.mutations.pattern_generators import (
    generator_add_inc_chain,
    generator_add_to_lea,
    generator_dec_chain,
    generator_dec_to_sub,
    generator_inc_to_add,
    generator_mov_with_junk_before,
    generator_xor_with_junk,
)
from r2morph.mutations.pattern_integration import PatternMatchIntegration
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.mutations.pattern_types import Instruction
from r2morph.utils.logging import setup_logging
from tests.integration.elf_emulator import emulate_exit_code
from tests.utils.process import run_command

_LINUX_X86_64 = "x86_64"
_EXPECTED_NATIVE_EXIT = 42
_EXPECTED_ADD_INC_EXIT = 41
_FLAGS_OUTPUT_SIZE = 16
_VALUE_OUTPUT_SIZE = 8
_STATUS_FLAG_MASK = (1 << 0) | (1 << 2) | (1 << 6) | (1 << 7) | (1 << 11)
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
    .rept 9
    nop
    .endr
    ret
.size target, .-target
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_AND_FLAGS_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    mov $0x1234, %eax
    and $0, %eax
    pushfq
    pop %r10
    mov %rax, observed(%rip)
    mov %r10, observed+8(%rip)
    mov $1, %eax
    mov $1, %edi
    lea observed(%rip), %rsi
    mov $16, %edx
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start
.section .data
.balign 8
observed: .quad 0, 0
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_ADD_LEA_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    movabs $0x123456789abcdef0, %rax
    add $7, %rax
    cmp %rax, %rax
    mov %rax, observed(%rip)
    mov $1, %eax
    mov $1, %edi
    lea observed(%rip), %rsi
    mov $8, %edx
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start
.section .data
.balign 8
observed: .quad 0
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_ADD_INC_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    mov $40, %edi
    add $1, %edi
    cmp $0, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_ADD_NEGATIVE_ONE_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    mov $40, %edi
    add $-1, %edi
    cmp $0, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_SUB_NEGATIVE_ONE_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    mov $40, %edi
    sub $-1, %edi
    cmp $0, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_ADD_INC_LIVE_FLAGS_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    mov $40, %edi
    add $1, %edi
    pushfq
    pop %r10
    mov %rdi, observed(%rip)
    mov %r10, observed+8(%rip)
    mov $1, %eax
    mov $1, %edi
    lea observed(%rip), %rsi
    mov $16, %edx
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
.size _start, .-_start
.section .data
.balign 8
observed: .quad 0, 0
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_SUB_SMALL_LIVE_FLAGS_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    mov $43, %eax
    sub $1, %eax
    setc %dil
    mov $60, %eax
    syscall
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_EXTRA_POOL_ASSEMBLIES = {
    "mov_reg_value": r"""
.section .text
.global _start
.type _start,@function
_start:
    call target
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.global target
.type target,@function
target:
    mov $42, %rbx
    mov %rbx, %rax
    .rept 10
    nop
    .endr
    ret
.size target, .-target
.section .note.GNU-stack,"",@progbits
""",
    "set_reg_to_0": r"""
.section .text
.global _start
.type _start,@function
_start:
    call target
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.global target
.type target,@function
target:
    mov $42, %eax
    mov $0, %eax
    .rept 10
    nop
    .endr
    ret
.size target, .-target
.section .note.GNU-stack,"",@progbits
""",
    "sub_small": r"""
.section .text
.global _start
.type _start,@function
_start:
    call target
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.global target
.type target,@function
target:
    mov $43, %eax
    sub $1, %eax
    .rept 10
    nop
    .endr
    ret
.size target, .-target
.section .note.GNU-stack,"",@progbits
""",
}

_NATIVE_PADDED_INC_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    mov $40, %eax
    inc %eax
    nop
    cmp $0, %eax
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_PADDED_DEC_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    mov $42, %eax
    dec %eax
    nop
    cmp $0, %eax
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_SHL_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    call target
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.global target
.type target,@function
target:
    mov $3, %rax
    shl $2, %rax
    cmp $0, %rax
    .rept 10
    nop
    .endr
    ret
.size target, .-target
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_SHL_LIVE_FLAGS_ASSEMBLY = r"""
.section .text
.global _start
.type _start,@function
_start:
    call target
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.global target
.type target,@function
target:
    mov $1, %eax
    shl $2, %eax
    setnz %dl
    movzbl %dl, %eax
    .rept 10
    nop
    .endr
    ret
.size target, .-target
.section .note.GNU-stack,"",@progbits
"""

_NATIVE_UNFITTED_POOL_ASSEMBLIES = {
    "inc_reg": r"""
.section .text
.global _start
.type _start,@function
_start:
    call target
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.global target
.type target,@function
target:
    mov $41, %eax
    inc %eax
    ret
.size target, .-target
.section .note.GNU-stack,"",@progbits
""",
    "dec_reg": r"""
.section .text
.global _start
.type _start,@function
_start:
    call target
    mov %eax, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.global target
.type target,@function
target:
    mov $43, %eax
    dec %eax
    ret
.size target, .-target
.section .note.GNU-stack,"",@progbits
""",
}


def _build_native_pattern_fixture(tmp_path: Path, name: str, assembly: str) -> Path:
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("requires a native x86-64 compiler")
    source = tmp_path / f"{name}.S"
    binary = tmp_path / name
    source.write_text(assembly)
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,--build-id=none", str(source), "-o", str(binary)],
        check=True,
        capture_output=True,
    )
    return binary


def _force_xor_with_junk_generator(monkeypatch: pytest.MonkeyPatch) -> None:
    original_choices = randomness.choices

    def choose_generator(population: list[object], **kwargs: object) -> list[object]:
        if generator_xor_with_junk in population:
            return [generator_xor_with_junk] * int(kwargs["k"])
        return original_choices(population, **kwargs)

    monkeypatch.setattr(randomness, "choices", choose_generator)


def _mutate_until_pool_selected(source: Path, tmp_path: Path, pool_name: str) -> tuple[Path, list[object]]:
    for seed in range(64):
        mutated = tmp_path / f"{source.name}-{pool_name}-{seed}"
        shutil.copyfile(source, mutated)
        shutil.copymode(source, mutated)
        mutation_pass = PatternSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 20, "seed": seed}
        )
        with Binary(mutated, writable=True) as binary:
            binary.analyze("aaa")
            mutation_pass.apply(binary)
            binary.save()
        records = mutation_pass.get_records()
        if any(record.metadata.get("pattern_pool") == pool_name for record in records):
            return mutated, records
    pytest.fail(f"no native mutation selected pattern pool {pool_name!r} in 64 deterministic seeds")


def _force_add_inc_generator(monkeypatch: pytest.MonkeyPatch) -> None:
    _force_pattern_generator(monkeypatch, generator_add_inc_chain)


def _force_pattern_generator(monkeypatch: pytest.MonkeyPatch, generator: object) -> None:
    def choose_generator(population: list[object], **kwargs: object) -> list[object]:
        chosen = generator if generator in population else population[0]
        return [chosen] * int(kwargs["k"])

    monkeypatch.setattr(randomness, "choices", choose_generator)


def _inject_partial_write(binary: Binary) -> dict[str, int]:
    state: dict[str, int] = {}
    real_read, real_write = binary.read_bytes, binary.write_bytes

    def partial_write(address: int, data: bytes) -> bool:
        if not state and real_read(address, len(data)) != data:
            original_bytes = real_read(address, len(data))
            changed = next(
                index for index, pair in enumerate(zip(original_bytes, data, strict=True)) if pair[0] != pair[1]
            )
            partial_size = changed + 1
            expect(partial_size < len(data), "pattern rewrite has no partial-write range")
            state["size"] = len(data)
            expect(real_write(address, data[:partial_size]), "could not inject partial pattern write")
            return False
        return real_write(address, data)

    binary.write_bytes = partial_write
    return state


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


def test_pattern_substitution_allows_add_to_lea_when_flags_are_dead(monkeypatch: pytest.MonkeyPatch) -> None:
    mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 31})
    instructions = [
        {"addr": 0x1000, "disasm": "add rax, 7", "size": 4},
        {"addr": 0x1004, "disasm": "ret", "size": 1},
    ]
    replacement = [
        Instruction(mnemonic="lea", operand_1="rax", operand_2="[rax + 7]", type="lea", opcode="lea rax, [rax + 7]")
    ]
    edit = {"pool": "add_small", "index": 0, "length": 1, "replacement": replacement}
    original_bytes = bytes.fromhex("4883c007")

    class MemoryBinary:
        data = original_bytes

        def read_bytes(self, _address: int, size: int) -> bytes:
            return self.data[:size]

        def write_bytes(self, _address: int, data: bytes) -> bool:
            self.data = data
            return True

    binary = MemoryBinary()
    monkeypatch.setattr(mutation_pass._integration, "enumerate_substitutions", lambda _instructions: [edit])
    monkeypatch.setattr(mutation_pass, "_assemble_replacement", lambda _binary, _address, _replacement: b"H\x8d@\x07")

    expect(not mutation_pass._preserves_flags(instructions[0], replacement))
    expect(mutation_pass._mutate_function(binary, 0x1000, instructions) == 1)
    expect(binary.data == bytes.fromhex("488d4007"))
    expect(mutation_pass.get_records()[0].metadata["pattern_pool"] == "add_small")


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
    expect(report["pass_support"]["PatternSubstitution"]["stability"] == "stable")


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
    shutil.copymode(original, mutated)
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


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_and_to_sub_preserves_native_result_and_status_flags(tmp_path: Path) -> None:
    original = _build_native_pattern_fixture(tmp_path, "pattern-and-flags-original", _NATIVE_AND_FLAGS_ASSEMBLY)
    original_result = run_command([str(original)], capture_output=True)
    expect(original_result.returncode == 0 and len(original_result.stdout) == _FLAGS_OUTPUT_SIZE, original_result)
    original_value, original_flags = struct.unpack("<QQ", original_result.stdout)

    mutated, records = _mutate_until_pool_selected(original, tmp_path, "and_reg_0")
    mutated_result = run_command([str(mutated)], capture_output=True)
    expect(mutated_result.returncode == 0 and len(mutated_result.stdout) == _FLAGS_OUTPUT_SIZE, mutated_result)
    mutated_value, mutated_flags = struct.unpack("<QQ", mutated_result.stdout)

    expect(
        original_value == mutated_value == 0
        and original_flags & _STATUS_FLAG_MASK == mutated_flags & _STATUS_FLAG_MASK,
        f"AND→SUB changed result or defined status flags: {original_result!r} -> {mutated_result!r}",
    )
    expect(
        any(
            record.original_disasm.startswith("and ")
            and record.mutated_disasm == "sub eax, eax"
            and record.metadata.get("pattern_pool") == "and_reg_0"
            for record in records
        ),
        f"expected a real AND→SUB patch from the and_reg_0 pool: {records!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_and_to_sub_partial_write_restores_native_image(tmp_path: Path) -> None:
    source = _build_native_pattern_fixture(tmp_path, "pattern-and-rollback-source", _NATIVE_AND_FLAGS_ASSEMBLY)
    original = source.read_bytes()

    for seed in range(64):
        target = tmp_path / f"pattern-and-partial-{seed}"
        shutil.copy2(source, target)
        with Binary(target, writable=True) as binary:
            binary.analyze("aaa")
            write_state = _inject_partial_write(binary)
            mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": seed})
            result = mutation_pass.apply(binary)
            binary.save()
        if write_state:
            expect(result["mutations_applied"] == 0, result)
            expect(not mutation_pass.get_records(), "partial-write rollback retained AND→SUB records")
            expect(target.read_bytes() == original, "partial-write rollback changed the native ELF image")
            return

    pytest.fail("no deterministic seed reached the AND→SUB native write for failure injection")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_and_to_sub_validation_rejection_restores_native_image(tmp_path: Path) -> None:
    source = _build_native_pattern_fixture(tmp_path, "pattern-and-validation-source", _NATIVE_AND_FLAGS_ASSEMBLY)
    original = source.read_bytes()

    class RejectValidation:
        def __init__(self) -> None:
            self.validations = 0

        def validate_mutation(self, _binary: Binary, _record: dict[str, object]) -> SimpleNamespace:
            self.validations += 1
            return SimpleNamespace(passed=False)

    for seed in range(64):
        target = tmp_path / f"pattern-and-reject-{seed}"
        shutil.copy2(source, target)
        validator = RejectValidation()
        with Binary(target, writable=True) as binary:
            binary.analyze("aaa")
            mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": seed})
            mutation_pass.bind_runtime(validation_manager=validator)
            result = mutation_pass.apply(binary)
            binary.save()
        if validator.validations:
            expect(result["mutations_applied"] == 0, result)
            expect(not mutation_pass.get_records(), "validation rejection retained AND→SUB records")
            expect(target.read_bytes() == original, "validation rejection changed the native ELF image")
            return

    pytest.fail("no deterministic seed reached AND→SUB validation for rollback injection")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_add_to_lea_preserves_native_output(tmp_path: Path) -> None:
    original = _build_native_pattern_fixture(tmp_path, "pattern-add-lea-original", _NATIVE_ADD_LEA_ASSEMBLY)
    original_result = run_command([str(original)], capture_output=True)
    expect(original_result.returncode == 0 and len(original_result.stdout) == _VALUE_OUTPUT_SIZE, original_result)

    mutated, records = _mutate_until_pool_selected(original, tmp_path, "add_small")
    mutated_result = run_command([str(mutated)], capture_output=True)

    expect(
        original_result.returncode == mutated_result.returncode == 0
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        f"ADD→LEA changed native output: {original_result!r} -> {mutated_result!r}",
    )
    expect(
        any(
            record.original_disasm.startswith("add ")
            and record.mutated_disasm.startswith("lea ")
            and record.metadata.get("pattern_pool") == "add_small"
            for record in records
        ),
        f"expected a real ADD→LEA patch from the add_small pool: {records!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_add_to_lea_partial_write_restores_native_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = _build_native_pattern_fixture(tmp_path, "pattern-add-lea-rollback-source", _NATIVE_ADD_LEA_ASSEMBLY)
    original_image = original.read_bytes()
    choices = randomness.choices

    def choose_lea(population: list[object], **kwargs: object) -> list[object]:
        if generator_add_to_lea in population:
            return [generator_add_to_lea] * int(kwargs["k"])
        return choices(population, **kwargs)

    monkeypatch.setattr(randomness, "choices", choose_lea)
    target = tmp_path / "pattern-add-lea-partial"
    shutil.copy2(original, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_state = _inject_partial_write(binary)
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state, "ADD→LEA did not reach the partial-write injection")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained ADD→LEA records")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the native ELF image")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_add_to_lea_validation_rejection_restores_native_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = _build_native_pattern_fixture(tmp_path, "pattern-add-lea-validation-source", _NATIVE_ADD_LEA_ASSEMBLY)
    original_image = original.read_bytes()
    choices = randomness.choices

    def choose_lea(population: list[object], **kwargs: object) -> list[object]:
        if generator_add_to_lea in population:
            return [generator_add_to_lea] * int(kwargs["k"])
        return choices(population, **kwargs)

    monkeypatch.setattr(randomness, "choices", choose_lea)

    class RejectValidation:
        def __init__(self) -> None:
            self.validations = 0

        def validate_mutation(self, _binary: Binary, _record: dict[str, object]) -> SimpleNamespace:
            self.validations += 1
            return SimpleNamespace(passed=False)

    validator = RejectValidation()
    target = tmp_path / "pattern-add-lea-rejected"
    shutil.copy2(original, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
        mutation_pass.bind_runtime(validation_manager=validator)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validator.validations == 1, f"ADD→LEA validation was not exercised: {validator.validations}")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validation rejection retained ADD→LEA records")
    expect(target.read_bytes() == original_image, "validation rejection changed the native ELF image")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_add_one_to_inc_preserves_native_result_when_flags_are_dead(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = _build_native_pattern_fixture(tmp_path, "pattern-add-inc-original", _NATIVE_ADD_INC_ASSEMBLY)
    original_result = run_command([str(original)], capture_output=True)
    expect(
        original_result.returncode == _EXPECTED_ADD_INC_EXIT
        and not original_result.stdout
        and not original_result.stderr
    )

    target = tmp_path / "pattern-add-inc-mutated"
    shutil.copy2(original, target)
    _force_add_inc_generator(monkeypatch)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_result = run_command([str(target)], capture_output=True)
    records = mutation_pass.get_records()
    expect(result["mutations_applied"] == 1, f"expected one bounded ADD→INC rewrite: {result!r}")
    expect(
        len(records) == 1
        and records[0].original_disasm.startswith("add ")
        and records[0].mutated_disasm == "inc edi"
        and records[0].metadata.get("pattern_pool") == "add_small",
        f"expected the exact ADD edi,1→INC edi mutation: {records!r}",
    )
    expect(
        original_result.returncode == mutated_result.returncode == _EXPECTED_ADD_INC_EXIT
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        f"ADD→INC changed native process observables: {original_result!r} -> {mutated_result!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
@pytest.mark.parametrize(
    "profile",
    [
        ("add_small", _NATIVE_ADD_NEGATIVE_ONE_ASSEMBLY, generator_add_inc_chain, "dec edi", 39),
        ("sub_small", _NATIVE_SUB_NEGATIVE_ONE_ASSEMBLY, generator_dec_chain, "inc edi", 41),
    ],
    ids=["add_negative_one_to_dec", "sub_negative_one_to_inc"],
)
def test_pattern_substitution_negative_small_immediate_uses_opposite_chain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    profile: tuple[str, str, object, str, int],
) -> None:
    pool_name, assembly, generator, replacement, expected_exit = profile
    target = _build_native_pattern_fixture(tmp_path, f"pattern-{pool_name}-negative-one", assembly)
    original_result = run_command([str(target)], capture_output=True)
    expect(original_result.returncode == expected_exit, original_result)
    _force_pattern_generator(monkeypatch, generator)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_result = run_command([str(target)], capture_output=True)
    records = mutation_pass.get_records()
    expect(result["mutations_applied"] == 1, result)
    expect(
        len(records) == 1
        and records[0].metadata.get("pattern_pool") == pool_name
        and records[0].mutated_disasm == replacement,
        records,
    )
    expect(
        mutated_result.returncode == original_result.returncode == expected_exit
        and mutated_result.stdout == original_result.stdout
        and mutated_result.stderr == original_result.stderr,
        f"signed {pool_name} chain changed native process result: {original_result!r} -> {mutated_result!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_add_to_inc_with_live_flags_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_native_pattern_fixture(tmp_path, "pattern-add-inc-live-flags", _NATIVE_ADD_INC_LIVE_FLAGS_ASSEMBLY)
    original = target.read_bytes()
    original_result = run_command([str(target)], capture_output=True)
    _force_add_inc_generator(monkeypatch)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_result = run_command([str(target)], capture_output=True)
    expect(result["mutations_applied"] == 0, f"live-flag ADD→INC was applied: {result!r}")
    expect(not mutation_pass.get_records(), "live-flag ADD→INC rejection retained a mutation record")
    expect(target.read_bytes() == original, "live-flag ADD→INC rejection changed the full ELF image")
    expect(
        original_result.returncode == mutated_result.returncode == 0
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        f"live-flag ADD→INC changed native process observables: {original_result!r} -> {mutated_result!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_add_to_inc_partial_write_restores_native_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _build_native_pattern_fixture(tmp_path, "pattern-add-inc-rollback-source", _NATIVE_ADD_INC_ASSEMBLY)
    original = source.read_bytes()
    target = tmp_path / "pattern-add-inc-partial"
    shutil.copy2(source, target)
    original_result = run_command([str(target)], capture_output=True)
    _force_add_inc_generator(monkeypatch)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_state = _inject_partial_write(binary)
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_result = run_command([str(target)], capture_output=True)
    expect(write_state, "ADD→INC did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"partial ADD→INC write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial ADD→INC rollback retained a mutation record")
    expect(target.read_bytes() == original, "partial ADD→INC rollback changed the full ELF image")
    expect(
        original_result.returncode == mutated_result.returncode == _EXPECTED_ADD_INC_EXIT
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        f"partial ADD→INC rollback changed native process observables: {original_result!r} -> {mutated_result!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_add_to_inc_validation_rejection_restores_native_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_native_pattern_fixture(tmp_path, "pattern-add-inc-validation", _NATIVE_ADD_INC_ASSEMBLY)
    original = target.read_bytes()
    original_result = run_command([str(target)], capture_output=True)
    _force_add_inc_generator(monkeypatch)

    class RejectValidation:
        def __init__(self) -> None:
            self.validations = 0

        def validate_mutation(self, _binary: Binary, _record: dict[str, object]) -> SimpleNamespace:
            self.validations += 1
            return SimpleNamespace(passed=False)

    validator = RejectValidation()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
        mutation_pass.bind_runtime(validation_manager=validator)
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_result = run_command([str(target)], capture_output=True)
    expect(validator.validations == 1, f"ADD→INC validation was not exercised: {validator.validations}")
    expect(result["mutations_applied"] == 0, f"validation rejection counted ADD→INC: {result!r}")
    expect(not mutation_pass.get_records(), "ADD→INC validation rejection retained a mutation record")
    expect(target.read_bytes() == original, "ADD→INC validation rejection changed the full ELF image")
    expect(
        original_result.returncode == mutated_result.returncode == _EXPECTED_ADD_INC_EXIT
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        f"ADD→INC validation rejection changed process observables: {original_result!r} -> {mutated_result!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
@pytest.mark.parametrize("pool_name", sorted(_NATIVE_EXTRA_POOL_ASSEMBLIES))
def test_pattern_substitution_additional_native_rule_families_preserve_exit(pool_name: str, tmp_path: Path) -> None:
    original = _build_native_pattern_fixture(
        tmp_path,
        f"pattern-{pool_name}-original",
        _NATIVE_EXTRA_POOL_ASSEMBLIES[pool_name],
    )
    original_result = run_command([str(original)], capture_output=True)
    mutated, records = _mutate_until_pool_selected(original, tmp_path, pool_name)
    mutated_result = run_command([str(mutated)], capture_output=True)

    expect(
        original_result.returncode == mutated_result.returncode
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        f"native {pool_name} rewrite changed process observables: " f"{original_result!r} -> {mutated_result!r}",
    )
    expect(
        any(record.metadata.get("pattern_pool") == pool_name for record in records),
        f"expected an applied {pool_name} rewrite: {records!r}",
    )
    if pool_name == "sub_small":
        expect(
            any(record.original_disasm == "sub eax, 1" and record.mutated_disasm == "dec eax" for record in records),
            f"expected the bounded SUB eax,1 → DEC eax rewrite: {records!r}",
        )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
@pytest.mark.parametrize(
    "case",
    [
        pytest.param(("inc_reg", generator_inc_to_add, _NATIVE_PADDED_INC_ASSEMBLY, "add eax, 1", 41), id="inc_reg"),
        pytest.param(("dec_reg", generator_dec_to_sub, _NATIVE_PADDED_DEC_ASSEMBLY, "sub eax, 1", 41), id="dec_reg"),
    ],
)
def test_pattern_substitution_inc_dec_uses_unreferenced_nop_padding(
    case: tuple[str, object, str, str, int],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    pool_name, generator, assembly, expected_disasm, expected_exit = case
    source = _build_native_pattern_fixture(tmp_path, f"pattern-{pool_name}-padded", assembly)
    original_result = run_command([str(source)], capture_output=True)
    expect(original_result.returncode == expected_exit, original_result)
    mutated = tmp_path / f"{source.name}-mutated"
    shutil.copyfile(source, mutated)
    shutil.copymode(source, mutated)
    _force_pattern_generator(monkeypatch, generator)
    mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})

    with Binary(mutated, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    record = next(
        (record for record in mutation_pass.get_records() if record.metadata.get("pattern_pool") == pool_name),
        None,
    )
    expect(result["mutations_applied"] == 1, f"{pool_name} did not consume NOP padding: {result!r}")
    expect(record is not None, f"no {pool_name} mutation record was produced")
    expect(record.mutated_disasm == expected_disasm, f"unexpected {pool_name} rewrite: {record!r}")
    expect(
        len(record.original_bytes) == len(record.mutated_bytes) and record.original_bytes.endswith(b"\x90"),
        record.original_bytes.hex(),
    )
    expect(record.mutated_bytes == (bytes.fromhex("83c001") if pool_name == "inc_reg" else bytes.fromhex("83e801")))
    mutated_result = run_command([str(mutated)], capture_output=True)
    expect(
        (mutated_result.returncode, mutated_result.stdout, mutated_result.stderr)
        == (original_result.returncode, original_result.stdout, original_result.stderr),
        f"{pool_name} rewrite changed native process observables: {original_result!r} -> {mutated_result!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_inc_to_add_restores_extended_span_after_partial_write(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source = _build_native_pattern_fixture(tmp_path, "pattern-inc-padding-partial", _NATIVE_PADDED_INC_ASSEMBLY)
    target = tmp_path / f"{source.name}-mutated"
    shutil.copyfile(source, target)
    shutil.copymode(source, target)
    original = target.read_bytes()
    mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
    state: dict[str, int] = {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        _force_pattern_generator(monkeypatch, generator_inc_to_add)
        state = _inject_partial_write(binary)
        mutation_pass.apply(binary)
        binary.save()

    expect(state.get("size") == len(bytes.fromhex("83c001")), f"partial write did not include NOP slack: {state!r}")
    expect(target.read_bytes() == original, "partial write rollback did not restore the full extended span")
    expect(not mutation_pass.get_records(), "partial write rollback retained a mutation record")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_inc_to_add_restores_extended_span_after_validation_rejection(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source = _build_native_pattern_fixture(tmp_path, "pattern-inc-padding-validation", _NATIVE_PADDED_INC_ASSEMBLY)
    target = tmp_path / f"{source.name}-mutated"
    shutil.copyfile(source, target)
    shutil.copymode(source, target)
    original = target.read_bytes()
    mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
    _force_pattern_generator(monkeypatch, generator_inc_to_add)

    class RejectValidation:
        validations = 0

        def validate_mutation(self, _binary: Binary, _record: dict[str, object]) -> SimpleNamespace:
            self.validations += 1
            return SimpleNamespace(passed=False)

    validator = RejectValidation()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass.bind_runtime(validation_manager=validator)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validator.validations == 1, f"extended-span mutation was not validated: {validator.validations}")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validation rejection retained the extended-span mutation record")
    expect(target.read_bytes() == original, "validation rollback did not restore the full extended span")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_sub_small_with_live_carry_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_native_pattern_fixture(
        tmp_path,
        "pattern-sub-small-live-carry",
        _NATIVE_SUB_SMALL_LIVE_FLAGS_ASSEMBLY,
    )
    original = target.read_bytes()
    original_result = run_command([str(target)], capture_output=True)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_result = run_command([str(target)], capture_output=True)
    expect(result["mutations_applied"] == 0, f"live-CF SUB→DEC was applied: {result!r}")
    expect(not mutation_pass.get_records(), "live-CF SUB→DEC rejection retained a mutation record")
    expect(target.read_bytes() == original, "live-CF SUB→DEC rejection changed the full ELF image")
    expect(
        original_result.returncode == mutated_result.returncode
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        f"live-CF SUB→DEC rejection changed native process observables: {original_result!r} -> {mutated_result!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_sub_small_partial_write_restores_native_image(tmp_path: Path) -> None:
    source = _build_native_pattern_fixture(
        tmp_path,
        "pattern-sub-small-rollback-source",
        _NATIVE_EXTRA_POOL_ASSEMBLIES["sub_small"],
    )
    original = source.read_bytes()

    for seed in range(64):
        target = tmp_path / f"pattern-sub-small-partial-{seed}"
        shutil.copyfile(source, target)
        write_state: dict[str, int] = {}
        with Binary(target, writable=True) as binary:
            binary.analyze("aaa")
            write_state = _inject_partial_write(binary)
            mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": seed})
            result = mutation_pass.apply(binary)
            binary.save()
        if write_state:
            expect(result["mutations_applied"] == 0, result)
            expect(not mutation_pass.get_records(), "partial-write rollback retained sub-small records")
            expect(target.read_bytes() == original, "partial-write rollback changed the native ELF image")
            return

    pytest.fail("no deterministic seed reached the sub-small native write for failure injection")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_sub_small_validation_rejection_restores_native_image(tmp_path: Path) -> None:
    source = _build_native_pattern_fixture(
        tmp_path,
        "pattern-sub-small-validation-source",
        _NATIVE_EXTRA_POOL_ASSEMBLIES["sub_small"],
    )
    original = source.read_bytes()

    class RejectValidation:
        def __init__(self) -> None:
            self.validations = 0

        def validate_mutation(self, _binary: Binary, _record: dict[str, object]) -> SimpleNamespace:
            self.validations += 1
            return SimpleNamespace(passed=False)

    for seed in range(64):
        target = tmp_path / f"pattern-sub-small-reject-{seed}"
        shutil.copyfile(source, target)
        validator = RejectValidation()
        with Binary(target, writable=True) as binary:
            binary.analyze("aaa")
            mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": seed})
            mutation_pass.bind_runtime(validation_manager=validator)
            result = mutation_pass.apply(binary)
            binary.save()
        if validator.validations:
            expect(result["mutations_applied"] == 0, result)
            expect(not mutation_pass.get_records(), "validation rejection retained sub-small records")
            expect(target.read_bytes() == original, "validation rejection changed the native ELF image")
            return

    pytest.fail("no deterministic seed reached sub-small mutation validation")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_shl_to_imul_preserves_native_result(tmp_path: Path) -> None:
    original = _build_native_pattern_fixture(tmp_path, "pattern-shl-imul-original", _NATIVE_SHL_ASSEMBLY)
    original_result = run_command([str(original)], capture_output=True)
    mutated, records = _mutate_until_pool_selected(original, tmp_path, "shl_reg")
    mutated_result = run_command([str(mutated)], capture_output=True)

    expect(
        original_result.returncode == mutated_result.returncode
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        f"SHL→IMUL changed native process observables: {original_result!r} -> {mutated_result!r}",
    )
    expect(
        any(record.metadata.get("pattern_pool") == "shl_reg" and "imul" in record.mutated_disasm for record in records),
        f"expected a size-preserving SHL→IMUL rewrite: {records!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_shl_with_live_flags_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_native_pattern_fixture(tmp_path, "pattern-shl-live-flags", _NATIVE_SHL_LIVE_FLAGS_ASSEMBLY)
    original = target.read_bytes()
    original_result = run_command([str(target)], capture_output=True)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261215})
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_result = run_command([str(target)], capture_output=True)
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "live-flag SHL rejection retained mutation records")
    expect(target.read_bytes() == original, "live-flag SHL rejection changed the full ELF image")
    expect(
        original_result.returncode == mutated_result.returncode
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        "live-flag SHL rejection changed process observables",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_shl_partial_write_restores_native_image(tmp_path: Path) -> None:
    source = _build_native_pattern_fixture(tmp_path, "pattern-shl-rollback-source", _NATIVE_SHL_ASSEMBLY)
    original = source.read_bytes()

    for seed in range(64):
        target = tmp_path / f"pattern-shl-partial-{seed}"
        shutil.copyfile(source, target)
        with Binary(target, writable=True) as binary:
            binary.analyze("aaa")
            write_state = _inject_partial_write(binary)
            mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": seed})
            result = mutation_pass.apply(binary)
            binary.save()
        if write_state:
            expect(result["mutations_applied"] == 0, result)
            expect(not mutation_pass.get_records(), "partial-write rollback retained SHL records")
            expect(target.read_bytes() == original, "partial-write rollback changed the native ELF image")
            return

    pytest.fail("no deterministic seed reached the SHL native write for failure injection")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_shl_validation_rejection_restores_native_image(tmp_path: Path) -> None:
    source = _build_native_pattern_fixture(tmp_path, "pattern-shl-validation-source", _NATIVE_SHL_ASSEMBLY)
    original = source.read_bytes()

    class RejectValidation:
        def __init__(self) -> None:
            self.validations = 0

        def validate_mutation(self, _binary: Binary, _record: dict[str, object]) -> SimpleNamespace:
            self.validations += 1
            return SimpleNamespace(passed=False)

    for seed in range(64):
        target = tmp_path / f"pattern-shl-reject-{seed}"
        shutil.copyfile(source, target)
        validator = RejectValidation()
        with Binary(target, writable=True) as binary:
            binary.analyze("aaa")
            mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": seed})
            mutation_pass.bind_runtime(validation_manager=validator)
            result = mutation_pass.apply(binary)
            binary.save()
        if validator.validations:
            expect(result["mutations_applied"] == 0, result)
            expect(not mutation_pass.get_records(), "validation rejection retained SHL records")
            expect(target.read_bytes() == original, "validation rejection changed the native ELF image")
            return

    pytest.fail("no deterministic seed reached SHL mutation validation")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
@pytest.mark.parametrize("pool_name", sorted(_NATIVE_UNFITTED_POOL_ASSEMBLIES))
def test_pattern_substitution_unfittable_inc_dec_are_native_noops(pool_name: str, tmp_path: Path) -> None:
    target = _build_native_pattern_fixture(
        tmp_path,
        f"pattern-{pool_name}-no-op",
        _NATIVE_UNFITTED_POOL_ASSEMBLIES[pool_name],
    )
    original = target.read_bytes()
    original_result = run_command([str(target)], capture_output=True)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261215})
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_result = run_command([str(target)], capture_output=True)
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), f"unfittable {pool_name} rewrite retained records")
    expect(target.read_bytes() == original, f"unfittable {pool_name} rewrite changed the full ELF image")
    expect(
        original_result.returncode == mutated_result.returncode
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        f"unfittable {pool_name} rewrite changed process observables",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
def test_pattern_substitution_junk_enhanced_xor_self_with_nop_is_native_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assembly = _NATIVE_EXTRA_POOL_ASSEMBLIES["set_reg_to_0"].replace("    mov $0, %eax", "    xor %eax, %eax")
    target = _build_native_pattern_fixture(
        tmp_path,
        "pattern-junk-enhanced-xor-self-no-op",
        assembly,
    )
    original = target.read_bytes()
    original_result = run_command([str(target)], capture_output=True)
    _force_xor_with_junk_generator(monkeypatch)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261215})
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_result = run_command([str(target)], capture_output=True)
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "oversized NOP-enhanced rewrite retained records")
    expect(target.read_bytes() == original, "oversized NOP-enhanced rewrite changed the full ELF image")
    expect(
        original_result.returncode == mutated_result.returncode
        and original_result.stdout == mutated_result.stdout
        and original_result.stderr == mutated_result.stderr,
        "oversized NOP-enhanced rewrite changed process observables",
    )


_JUNK_ENHANCED_GENERATORS = (
    pytest.param(generator_xor_with_junk, "xor eax, eax; nop", id="xor_then_nop"),
    pytest.param(generator_mov_with_junk_before, "nop; xor eax, eax", id="nop_then_xor"),
)


def _force_junk_enhanced_generator(
    mutation_pass: PatternSubstitutionPass, monkeypatch: pytest.MonkeyPatch, generator: object
) -> None:
    _force_pattern_generator(monkeypatch, generator)
    enumerate_substitutions = mutation_pass._integration.enumerate_substitutions
    monkeypatch.setattr(
        mutation_pass._integration,
        "enumerate_substitutions",
        lambda instructions: [
            edit for edit in enumerate_substitutions(instructions) if edit["pool"] == "junk_enhanced"
        ],
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
@pytest.mark.parametrize(("generator", "replacement_disasm"), _JUNK_ENHANCED_GENERATORS)
def test_pattern_substitution_junk_enhanced_zero_move_to_xor_preserves_native_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, generator: object, replacement_disasm: str
) -> None:
    target = _build_native_pattern_fixture(
        tmp_path, "pattern-junk-enhanced-zero-to-xor", _NATIVE_EXTRA_POOL_ASSEMBLIES["set_reg_to_0"]
    )
    original_result = run_command([str(target)], capture_output=True)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
        _force_junk_enhanced_generator(mutation_pass, monkeypatch, generator)
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_result = run_command([str(target)], capture_output=True)
    records = mutation_pass.get_records()
    expect(result["mutations_applied"] == 1, result)
    expect(
        len(records) == 1
        and records[0].original_disasm == "mov eax, 0"
        and records[0].mutated_disasm == replacement_disasm
        and records[0].metadata.get("pattern_pool") == "junk_enhanced",
        records,
    )
    expect(
        (original_result.returncode, original_result.stdout, original_result.stderr)
        == (mutated_result.returncode, mutated_result.stdout, mutated_result.stderr)
        == (0, b"", b""),
        f"junk-enhanced zero rewrite changed native output: {original_result!r} -> {mutated_result!r}",
    )


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
@pytest.mark.parametrize(("generator", "_replacement_disasm"), _JUNK_ENHANCED_GENERATORS)
def test_pattern_substitution_junk_enhanced_zero_move_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, generator: object, _replacement_disasm: str
) -> None:
    target = _build_native_pattern_fixture(
        tmp_path, "pattern-junk-enhanced-zero-noop", _NATIVE_EXTRA_POOL_ASSEMBLIES["set_reg_to_0"]
    )
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 0.0, "seed": 20261216})
        _force_junk_enhanced_generator(mutation_pass, monkeypatch, generator)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero junk-enhanced rewrite retained records")
    expect(target.read_bytes() == original, "probability-zero junk-enhanced rewrite changed the full ELF image")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
@pytest.mark.parametrize(("generator", "_replacement_disasm"), _JUNK_ENHANCED_GENERATORS)
def test_pattern_substitution_junk_enhanced_zero_move_partial_write_restores_native_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, generator: object, _replacement_disasm: str
) -> None:
    target = _build_native_pattern_fixture(
        tmp_path, "pattern-junk-enhanced-zero-partial", _NATIVE_EXTRA_POOL_ASSEMBLIES["set_reg_to_0"]
    )
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_state = _inject_partial_write(binary)
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
        _force_junk_enhanced_generator(mutation_pass, monkeypatch, generator)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state, "junk-enhanced zero rewrite did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial junk-enhanced rollback retained a mutation record")
    expect(target.read_bytes() == original, "partial junk-enhanced rollback changed the full ELF image")


@pytest.mark.integration
@pytest.mark.skipif(
    sys.platform != "linux" or platform.machine().lower() not in {_LINUX_X86_64, "amd64"},
    reason="requires native Linux x86-64",
)
@pytest.mark.parametrize(("generator", "_replacement_disasm"), _JUNK_ENHANCED_GENERATORS)
def test_pattern_substitution_junk_enhanced_zero_move_validation_rejection_restores_native_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, generator: object, _replacement_disasm: str
) -> None:
    target = _build_native_pattern_fixture(
        tmp_path, "pattern-junk-enhanced-zero-validation", _NATIVE_EXTRA_POOL_ASSEMBLIES["set_reg_to_0"]
    )
    original = target.read_bytes()

    class RejectValidation:
        def __init__(self) -> None:
            self.validations = 0

        def validate_mutation(self, _binary: Binary, _record: dict[str, object]) -> SimpleNamespace:
            self.validations += 1
            return SimpleNamespace(passed=False)

    validator = RejectValidation()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "seed": 20261216})
        _force_junk_enhanced_generator(mutation_pass, monkeypatch, generator)
        mutation_pass.bind_runtime(validation_manager=validator)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validator.validations == 1, validator.validations)
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validation rejection retained junk-enhanced records")
    expect(target.read_bytes() == original, "validation rejection changed the full junk-enhanced ELF image")
