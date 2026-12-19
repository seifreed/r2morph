"""Verify native x86-64 Mach-O mutation under macOS execution."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core import randomness
from r2morph.core.binary import Binary
from r2morph.core.engine import MorphEngine
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.mutations.code_mobility import CodeMobilityPass
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.mutations.function_outlining import FunctionOutliningPass
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from r2morph.mutations.stack_strings import StackStringsPass
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from r2morph.platform.codesign import CodeSigner
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.polymorphic_engine_profiles import (
    assert_disabled_profile_is_full_file_noop,
    assert_partial_write_restores_full_file,
    assert_validator_exception_restores_full_file,
)
from tests.utils.process import run_command

_MIN_MACHO_X86_64_REORDERED_BLOCKS = 3
_MACHO_X86_64_BITS = 64
_MIN_REGISTER_SUBSTITUTION_BYTES_FOR_PARTIAL_WRITE = 2
_RegisterSubstitutionPlan = tuple[
    dict[str, object],
    list[dict[str, object]],
    tuple[str, str],
    list[tuple[dict[str, object], str, bytes, str, str]],
]


def _build_x86_64_macho(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) long transform(long value) {\n"
        '    __asm__ volatile("mov %0, %%r8\\n\\tadd $1, %%r8\\n\\tmov %%r8, %0" '
        ': "+r"(value) : : "r8", "cc");\n'
        "    return value;\n"
        "}\n"
        '__attribute__((used)) static const char evidence[] = "macho-x86-64-string-evidence";\n'
        'int main(void) { puts("hello"); return transform(41) == 42 ? 0 : 1; }\n',
        encoding="utf-8",
    )
    binary = tmp_path / "macho_x86_64"
    run_command(
        [clang, "-arch", "x86_64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _build_x86_64_macho_for_pattern_substitution(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64_pattern_substitution.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) unsigned long transform(unsigned long value, unsigned char *carry_out) {\n"
        "  unsigned long result;\n"
        "  unsigned char carry;\n"
        "  __asm__ volatile(\n"
        '    "mov %[value], %%r8\\n\\t"\n'
        '    "add $1, %%r8\\n\\t"\n'
        '    "setc %[carry]\\n\\t"\n'
        '    "mov %%r8, %[result]"\n'
        '    : [carry] "=&q"(carry), [result] "=&r"(result)\n'
        '    : [value] "r"(value)\n'
        '    : "r8", "cc");\n'
        "  *carry_out = carry;\n"
        "  return result;\n"
        "}\n"
        "int main(void) {\n"
        "  unsigned long values[] = {0, 1, 0x7fffffffffffffffUL, 0xfffffffffffffffeUL, 0xffffffffffffffffUL};\n"
        "  for (unsigned index = 0; index < sizeof(values) / sizeof(values[0]); ++index) {\n"
        "    unsigned char carry;\n"
        "    unsigned long result = transform(values[index], &carry);\n"
        '    printf("%016lx:%016lx:%u\\n", values[index], result, carry);\n'
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    binary = tmp_path / "macho_x86_64_pattern_substitution"
    run_command(
        [clang, "-arch", "x86_64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _macho_x86_64_pattern_substitution_target(binary: Binary) -> dict[str, object]:
    return next(
        function
        for function in binary.get_functions()
        if str(function.get("name", "")).rsplit(".", maxsplit=1)[-1].lstrip("_") == "transform"
    )


def _build_x86_64_macho_for_block_reordering(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64_block_reordering.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int branchy(int value) {\n"
        "    int result;\n"
        "    if (value < 0) result = value * 3 + 7;\n"
        "    else result = value / 2 - 5;\n"
        "    if (result == 4) result += 11;\n"
        "    else result -= 3;\n"
        "    return result;\n"
        "}\n"
        "int main(void) {\n"
        "    static const int inputs[] = {-9, -2, -1, 0, 2, 5, 10, 18, 21};\n"
        "    for (unsigned index = 0; index < sizeof(inputs) / sizeof(inputs[0]); ++index)\n"
        '        printf("%d:%d\\n", inputs[index], branchy(inputs[index]));\n'
        "    return 0;\n"
        "}\n",
        encoding="ascii",
    )
    binary = tmp_path / "macho_x86_64_block_reordering"
    run_command(
        [clang, "-arch", "x86_64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _build_x86_64_macho_with_substitution_forms(tmp_path: Path, optimization: str = "-O0") -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64_substitution_forms.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) unsigned long transform(void) {\n"
        "    unsigned long result;\n"
        '    __asm__ volatile("mov $0, %%rax\\n\\t"'
        '                  "xor %%ebx, %%ebx\\n\\t"'
        '                  "sub %%ecx, %%ecx\\n\\t"'
        '                  "mov %%rdx, %%rdx\\n\\t"'
        '                  "add $1, %%rax\\n\\t"'
        '                  "test %%rax, %%rax\\n\\t"'
        '                  "mov %%rax, %0"'
        '                  : "=r"(result) : : "rax", "rbx", "rcx", "rdx", "cc");\n'
        "    return result;\n"
        "}\n"
        "__attribute__((naked, noinline, used)) void unsupported_shape(void) {\n"
        '    __asm__ volatile("cpuid\\n\\tret");\n'
        "}\n"
        'int main(void) { unsigned long value = transform(); printf("%lu\\n", value); '
        "return value == 1 ? 0 : 1; }\n",
        encoding="utf-8",
    )
    binary = tmp_path / f"macho_x86_64_substitution_forms_{optimization[1:]}"
    run_command(
        [clang, "-arch", "x86_64", optimization, "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _build_x86_64_macho_with_api_hashing_cave(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64_api_hashing.c"
    source.write_text(
        "#include <stdlib.h>\n"
        '__asm__(".section __TEXT,__text,regular,pure_instructions\\n"'
        '        "L_api_hashing_cave:\\n"'
        '        ".rept 32\\n nop\\n .endr\\n");\n'
        "int main(void) { void *p = malloc(16); free(p); return p == 0; }\n",
        encoding="utf-8",
    )
    binary = tmp_path / "macho_x86_64_api_hashing"
    run_command(
        [clang, "-arch", "x86_64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _build_x86_64_macho_with_opaque_predicate_cave(tmp_path: Path) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64_opaque_predicates.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  if (value > 9) value = value * 3 + 2; else value += 11;\n"
        "  value += 5;\n"
        '  __asm__ volatile(".rept 16\\n nop\\n .endr" ::: "memory");\n'
        "  if (value & 1) value ^= 0x1234; else value += 7;\n"
        "  return value;\n"
        "}\n"
        '__asm__(".section __TEXT,__text,regular,pure_instructions\\n"'
        '        "L_opaque_predicate_cave:\\n"'
        '        " .rept 512\\n\\t nop\\n\\t .endr\\n\\t ret\\n");\n'
        "int main(void) {\n"
        "  int inputs[] = {-20, 0, 9, 10, 17, 42};\n"
        "  for (unsigned i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {\n"
        '    printf("%d\\n", transform(inputs[i]));\n'
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    binary = tmp_path / "macho_x86_64_opaque_predicates"
    run_command(
        [clang, "-arch", "x86_64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _build_x86_64_macho_with_stack_cave(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64_stack_strings.c"
    source.write_text(
        '__asm__(".section __TEXT,__text,regular,pure_instructions\\n"\n'
        '        ".globl _main\\n"\n'
        '        "_main:\\n"\n'
        '        "sub $8, %rsp\\n"\n'
        '        "lea L_stack_evidence(%rip), %rdi\\n"\n'
        '        "call _puts\\n"\n'
        '        "add $8, %rsp\\n"\n'
        '        "xor %eax, %eax\\n"\n'
        '        "ret\\n"\n'
        '        ".section __TEXT,__cstring,cstring_literals\\n"\n'
        '        "L_stack_evidence:\\n"\n'
        '        ".asciz \\"stack-macho-native-evidence\\"\\n"\n'
        '        ".section __TEXT,__text,regular,pure_instructions\\n"\n'
        '        ".globl _stack_string_cave\\n"\n'
        '        "_stack_string_cave:\\n"\n'
        '        ".rept 512\\n"\n'
        '        "nop\\n"\n'
        '        ".endr\\n"\n'
        '        "ret\\n");\n',
        encoding="utf-8",
    )
    binary = tmp_path / "macho_x86_64_stack_strings"
    run_command(
        [clang, "-arch", "x86_64", "-O2", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _build_x86_64_macho_with_anti_disassembly_cave(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64_anti_disassembly.c"
    candidates = "".join(
        f"__attribute__((noinline)) int candidate_{index}(int value) {{ "
        '__asm__ volatile(".rept 40\\n nop\\n .endr" ::: "memory"); '
        f"return value + {index + 1}; }}\n"
        for index in range(12)
    )
    source.write_text(
        "#include <stdio.h>\n" + candidates + '__asm__(".section __TEXT,__text,regular,pure_instructions\\n"'
        '        ".globl _decoy_cave\\n"'
        '        "_decoy_cave:\\n"'
        '        ".rept 512\\n"'
        '        "nop\\n"'
        '        ".endr\\n"'
        '        "ret\\n");\n'
        "int main(void) { int total = 0;\n"
        + "".join(f"  total += candidate_{index}({index});\n" for index in range(12))
        + '  printf("%d\\n", total); return 0; }\n',
        encoding="utf-8",
    )
    binary = tmp_path / "macho_x86_64_anti_disassembly"
    run_command(
        [clang, "-arch", "x86_64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _build_x86_64_macho_with_short_jump(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64_short_jump.c"
    source.write_text(
        "__attribute__((noinline)) int check_flags(void) {\n"
        "  unsigned int result;\n"
        "  __asm__ volatile(\n"
        '      "xor %%ecx, %%ecx\\n\\t"\n'
        '      "mov $0, %%eax\\n\\t"\n'
        '      "cmp $1, %%eax\\n\\t"\n'
        '      "jrcxz 1f\\n\\t"\n'
        '      ".rept 8\\n\\tnop\\n\\t.endr\\n\\t"\n'
        '      "1:\\n\\t"\n'
        '      "setnz %%al\\n\\t"\n'
        '      "movzbl %%al, %%eax\\n\\t"\n'
        '      : "=a"(result) : : "rcx", "cc");\n'
        "  return (int)result;\n"
        "}\n"
        "#include <stdio.h>\n"
        'int main(void) { puts("hello"); return check_flags() != 1; }\n',
        encoding="utf-8",
    )
    binary = tmp_path / "macho_x86_64_short_jump"
    run_command(
        [clang, "-arch", "x86_64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _execute_x86_64_macho(binary: Path) -> tuple[int, str, str]:
    result = run_command(
        [binary],
        capture_output=True,
        check=False,
        text=True,
        timeout=30,
    )
    return result.returncode, result.stdout, result.stderr


def _require_x86_64_macho_native() -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        arch = shutil.which("arch")
        if arch is None or run_command([arch, "-x86_64", "/usr/bin/true"], check=False).returncode:
            pytest.skip("x86-64 Mach-O execution requires Intel macOS or Rosetta")


def _macho_x86_64_register_substitution_plan(
    binary: Binary,
    mutation_pass: RegisterSubstitutionPass,
    *,
    require_partial_write: bool = False,
) -> _RegisterSubstitutionPlan:
    function = next(
        candidate
        for candidate in binary.get_functions()
        if str(candidate.get("name", "")).rsplit(".", maxsplit=1)[-1].lstrip("_") == "transform"
    )
    instructions = binary.get_function_disasm(int(function["addr"]))
    arch_family, bits = binary.get_arch_family()
    arch = "x64" if arch_family == "x86" and bits == _MACHO_X86_64_BITS else arch_family
    binary_format = binary.get_arch_info().get("format")
    candidate_summaries: list[str] = []
    for original_register, substitute_register in mutation_pass._find_substitution_candidates(
        instructions,
        arch,
        binary_format=binary_format,
    ):
        prepared = mutation_pass._prepare_substitution(
            binary,
            function,
            instructions,
            original_register,
            substitute_register,
        )
        if not prepared:
            continue
        if require_partial_write:
            partial_write_index = None
            for index, (instruction, _replacement, new_bytes, _original, _substitute) in enumerate(prepared):
                original_bytes = binary.read_bytes(int(instruction["addr"]), len(new_bytes))
                differing_offsets = [
                    offset
                    for offset, (old, new) in enumerate(zip(original_bytes, new_bytes, strict=True))
                    if old != new
                ]
                candidate_summaries.append(
                    f"{original_register}->{substitute_register}:{instruction.get('disasm')}:"
                    f"size={len(new_bytes)},diffs={differing_offsets}"
                )
                if (
                    len(new_bytes) >= _MIN_REGISTER_SUBSTITUTION_BYTES_FOR_PARTIAL_WRITE
                    and differing_offsets
                    and differing_offsets[0] < len(new_bytes) - 1
                ):
                    partial_write_index = index
                    break
            if partial_write_index is None:
                continue
            prepared.insert(0, prepared.pop(partial_write_index))
        return function, instructions, (original_register, substitute_register), prepared
    raise AssertionError(
        "Mach-O x86-64 transform fixture has no suitable register substitution candidate: " f"{candidate_summaries!r}"
    )


def _build_x86_64_macho_for_register_substitution_without_candidates(tmp_path: Path) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64_register_substitution_no_candidates.c"
    source.write_text(
        "__attribute__((noinline)) long transform(void) { return 42; }\n"
        "int main(void) { return transform() == 42 ? 0 : 1; }\n",
        encoding="ascii",
    )
    binary = tmp_path / "macho_x86_64_register_substitution_no_candidates"
    run_command(
        [clang, "-arch", "x86_64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


def _require_intel_x86_64_macho_native() -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native Mach-O x86-64 block-reordering evidence requires macOS Intel")


def _macho_x86_64_opaque_predicate_target(binary: Binary) -> dict[str, object]:
    return next(function for function in binary.get_functions() if function["name"] == "main")


def _macho_x86_64_block_reordering_target(binary: Binary) -> dict[str, object]:
    return next(
        function
        for function in binary.get_functions()
        if str(function.get("name", "")).rsplit(".", maxsplit=1)[-1].lstrip("_") == "branchy"
    )


@pytest.mark.integration
def test_macho_x86_64_block_reordering_preserves_native_observables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_intel_x86_64_macho_native()

    binary_path = _build_x86_64_macho_for_block_reordering(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute_x86_64_macho(binary_path)
    expect(original == (0, "-9:-23\n-2:-2\n-1:15\n0:-8\n2:-7\n5:-6\n10:-3\n18:15\n21:2\n", ""))

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = _macho_x86_64_block_reordering_target(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    mutated_image = binary_path.read_bytes()
    expect(result["functions_mutated"] == 1, f"Mach-O x86-64 block reordering did not mutate branchy: {result!r}")
    expect(
        result["total_blocks_reordered"] >= _MIN_MACHO_X86_64_REORDERED_BLOCKS,
        f"Mach-O x86-64 did not reorder multiple blocks: {result!r}",
    )
    expect(records, "successful Mach-O x86-64 block reordering did not retain a mutation record")
    expect(mutated_image != original_image, "Mach-O x86-64 block reordering did not alter the image")
    expect(CodeSigner().sign(binary_path, adhoc=True), "failed to sign mutated Mach-O x86-64 image")
    expect(CodeSigner().verify(binary_path), "mutated Mach-O x86-64 signature verification failed")
    expect(
        _execute_x86_64_macho(binary_path) == original,
        f"Mach-O x86-64 block reordering changed native outputs for {target.get('name')}: {original!r}",
    )


@pytest.mark.integration
def test_macho_x86_64_block_reordering_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_intel_x86_64_macho_native()

    binary_path = _build_x86_64_macho_for_block_reordering(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute_x86_64_macho(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = BlockReorderingPass({"probability": 0.0, "max_functions": 1, "seed": 1}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 reordered Mach-O x86-64 blocks: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O x86-64 image")
    expect(_execute_x86_64_macho(binary_path) == original, "probability=0 changed native Mach-O execution")


@pytest.mark.integration
def test_macho_x86_64_block_reordering_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_intel_x86_64_macho_native()

    binary_path = _build_x86_64_macho_for_block_reordering(tmp_path)
    original_image = binary_path.read_bytes()
    original = _execute_x86_64_macho(binary_path)
    write_attempts: list[tuple[int, int]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = _macho_x86_64_block_reordering_target(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        real_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_attempts:
                write_attempts.append((address, len(data)))
                expect(len(data) > 1, "Mach-O x86-64 fixture did not issue a multi-byte reorder write")
                expect(real_write_bytes(address, data[:1]), "could not inject a partial Mach-O x86-64 write")
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        binary.save()

    expect(write_attempts, "Mach-O x86-64 fixture did not attempt a block-reordering write")
    expect(result["mutations_applied"] == 0, f"partial Mach-O x86-64 reorder was counted: {result!r}")
    expect(binary_path.read_bytes() == original_image, "partial write changed the full Mach-O x86-64 image")
    expect(_execute_x86_64_macho(binary_path) == original, "partial-write rollback changed Mach-O execution")


@pytest.mark.integration
def test_macho_x86_64_block_reordering_validation_rejection_rolls_back_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_intel_x86_64_macho_native()

    original_path = _build_x86_64_macho_for_block_reordering(tmp_path)
    original_image = original_path.read_bytes()
    original = _execute_x86_64_macho(original_path)
    session = MorphSession(tmp_path / "macho-x86-64-block-reordering-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        target = _macho_x86_64_block_reordering_target(binary)
        # Restrict the fixture to the multi-block target; unrelated startup functions are out of scope.
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        result = mutation_pass.apply(binary)
        binary.save()

    rejected = _execute_x86_64_macho(working_path)
    expect(validation_calls, "Mach-O x86-64 block reordering did not reach validation")
    expect(result["mutations_applied"] == 0, f"rejected Mach-O x86-64 reorder was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained Mach-O x86-64 reorder records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full Mach-O x86-64 image")
    expect(rejected == original, "validation rejection changed native Mach-O x86-64 execution")
    expect(session.cleanup(), "Mach-O x86-64 validation-rejection session cleanup failed")


@pytest.mark.integration
@pytest.mark.parametrize("optimization", ["-O0", "-O2"], ids=["O0", "O2"])
def test_macho_x86_64_instruction_substitution_preserves_native_observables(tmp_path: Path, optimization: str) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")

    original = _build_x86_64_macho_with_substitution_forms(tmp_path, optimization)
    protected = tmp_path / "macho_x86_64_substituted"
    shutil.copy2(original, protected)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        functions = binary.get_functions()
        transform = next(function for function in functions if "_transform" in function["name"])
        unsupported = next(function for function in functions if "_unsupported_shape" in function["name"])
        unsupported_bytes = binary.read_bytes(unsupported["addr"], unsupported["size"])
        mutation_pass = InstructionSubstitutionPass({"probability": 1.0, "force_different": True, "seed": 123})
        result = mutation_pass.run(binary)
        binary.save()

    original_result = _execute_x86_64_macho(original)
    substituted_result = _execute_x86_64_macho(protected)
    with Binary(protected) as binary:
        binary.analyze("aa")
        unsupported_after = binary.read_bytes(unsupported["addr"], unsupported["size"])

    transform_end = transform["addr"] + transform["size"]
    transform_mutations = [
        mutation for mutation in result["mutations"] if transform["addr"] <= mutation["start_address"] < transform_end
    ]
    original_forms = {mutation["metadata"]["equivalence_original_pattern"] for mutation in transform_mutations}
    expected_forms = {
        "mov rax, 0",
        "xor ebx, ebx",
        "sub ecx, ecx",
        "mov rdx, rdx",
        "add rax, 1",
        "test rax, rax",
    }
    unsupported_mutations = [
        mutation
        for mutation in result["mutations"]
        if unsupported["addr"] <= mutation["start_address"] < unsupported["addr"] + unsupported["size"]
    ]
    expect(
        result["mutations_applied"] >= len(expected_forms)
        and expected_forms <= original_forms
        and all(
            mutation["metadata"]["equivalence_replacement_pattern"]
            != mutation["metadata"]["equivalence_original_pattern"]
            for mutation in transform_mutations
        )
        and unsupported_after == unsupported_bytes
        and not unsupported_mutations
        and original_result == substituted_result == (0, "1\n", ""),
        f"Mach-O instruction substitution coverage failed: {result=}, {original_forms=}, "
        f"{unsupported_bytes.hex()=}, {unsupported_after.hex()=}, {original_result=}, {substituted_result=}",
    )


@pytest.mark.integration
def test_macho_x86_64_instruction_substitution_rolls_back_rejected_mutations(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")

    original = _build_x86_64_macho_with_substitution_forms(tmp_path)
    original_bytes = original.read_bytes()
    session = MorphSession(tmp_path / "rollback-session")
    working_copy = session.start(original)

    class RejectEverySubstitution:
        @staticmethod
        def capture_structural_baseline(_binary: Binary, _function_address: int) -> dict[str, object]:
            return {}

        @staticmethod
        def validate_mutation(_binary: Binary, _record: dict[str, object]) -> SimpleNamespace:
            return SimpleNamespace(passed=False)

    with Binary(working_copy, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = InstructionSubstitutionPass({"probability": 1.0, "force_different": True, "seed": 123})
        mutation_pass.bind_runtime(
            validation_manager=RejectEverySubstitution(), session=session, checkpoint_per_mutation=True
        )
        result = mutation_pass.run(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"rejected mutations were counted as applied: {result!r}")
    expect(not mutation_pass.get_records(), "rejected substitutions left mutation records behind")
    expect(working_copy.read_bytes() == original_bytes, "rejected Mach-O substitutions were not fully rolled back")
    expect(
        _execute_x86_64_macho(working_copy) == _execute_x86_64_macho(original),
        "Mach-O execution changed after every substitution was rejected",
    )


@pytest.mark.integration
def test_macho_x86_64_instruction_substitution_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")

    binary_path = _build_x86_64_macho_with_substitution_forms(tmp_path)
    original_image = binary_path.read_bytes()
    write_attempts: list[tuple[int, bytes]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        real_write_bytes = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            write_attempts.append((address, bytes(data)))
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_write)
        mutation_pass = InstructionSubstitutionPass({"probability": 0.0, "force_different": True, "seed": 123})
        result = mutation_pass.run(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied Mach-O substitutions: {result!r}")
    expect(result["candidates_found"] > 0, "probability=0 fixture had no substitution candidates")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O substitution records")
    expect(not write_attempts, f"probability=0 attempted Mach-O substitution writes: {write_attempts!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_x86_64_instruction_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")

    original = _build_x86_64_macho_with_substitution_forms(tmp_path)
    protected = tmp_path / "macho_x86_64_substitution_partial_write"
    shutil.copy2(original, protected)
    original_image = protected.read_bytes()
    original_result = _execute_x86_64_macho(original)
    write_attempts: list[tuple[int, int]] = []

    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        transform = next(function for function in binary.get_functions() if "_transform" in function["name"])
        mutation_pass = InstructionSubstitutionPass(
            {"probability": 1.0, "force_different": True, "max_substitutions_per_function": 1, "seed": 123}
        )
        arch_family, _bits = binary.get_arch_family()
        candidate = next(
            instruction
            for instruction in binary.get_function_disasm(transform["addr"])
            if mutation_pass._get_equivalents(instruction, arch_family)[0] == "mov rdx, rdx"
        )
        expect(
            "xchg rdx, rdx" in mutation_pass._get_equivalents(candidate, arch_family)[1],
            "Mach-O substitution fixture lost its known multi-byte equivalent",
        )
        choice_attempts: list[str] = []
        real_write_bytes = binary.write_bytes

        def choose_known_equivalent(original_pattern: str, _equivalents: list[str], _mutation_count: int):
            choice_attempts.append(original_pattern)
            return "xchg rdx, rdx" if original_pattern == "mov rdx, rdx" else None

        def fail_first_write_partially(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if address == candidate["addr"] and data != current and not write_attempts:
                write_attempts.append((address, len(data)))
                expect(len(data) > 1, "forced Mach-O substitution did not produce a multi-byte write")
                partial_size = next(
                    index + 1 for index, (new, old) in enumerate(zip(data, current, strict=True)) if new != old
                )
                expect(partial_size < len(data), "Mach-O substitution has no shorter differing write prefix")
                expect(
                    real_write_bytes(address, data[:partial_size]),
                    "could not inject a partial Mach-O substitution write",
                )
                expect(
                    binary.read_bytes(address, len(data)) != current,
                    "partial Mach-O substitution write did not change the candidate bytes",
                )
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_first_write_partially)

        def select_single_candidate(_binary: Binary, _functions: list[dict[str, object]], _arch: str):
            return [(transform, [candidate])]

        monkeypatch.setattr(mutation_pass, "_select_candidates", select_single_candidate)
        monkeypatch.setattr(mutation_pass, "_choose_equivalent", choose_known_equivalent)
        monkeypatch.setattr(randomness, "chance", lambda _probability: True)
        result = mutation_pass.run(binary)
        binary.save()

    expect(
        choice_attempts == ["mov rdx, rdx"] and write_attempts,
        f"Mach-O fixture did not reach its deterministic substitution write: {result=}, {choice_attempts=}, "
        f"{candidate['addr']=}, {write_attempts=}",
    )
    expect(result["mutations_applied"] == 0, f"partial Mach-O substitution was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial Mach-O substitution retained mutation records")
    expect(protected.read_bytes() == original_image, "partial write changed the full Mach-O image")
    expect(
        _execute_x86_64_macho(protected) == original_result,
        "partial-write rollback changed native Mach-O execution",
    )


@pytest.mark.integration
def test_macho_x86_64_api_hashing_preserves_native_observables(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    original = _build_x86_64_macho_with_api_hashing_cave(tmp_path)
    protected = tmp_path / "macho_x86_64_api_hashing_mutated"
    shutil.copy2(original, protected)
    original_result = _execute_x86_64_macho(original)
    api_names = ("malloc", "free")
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = APIHashingPass(config={"api_list": list(api_names)}).apply(binary)
        binary.save()

    mutated_result = _execute_x86_64_macho(protected)
    expect(
        result["imports_hashed"] == len(api_names),
        f"Mach-O API hashing did not patch both imports: {result!r}",
    )
    expect(
        original_result == mutated_result == (0, "", ""),
        f"Mach-O API hashing changed native execution: {original_result=}, {mutated_result=}, {result=}",
    )


@pytest.mark.integration
def test_macho_x86_64_api_hashing_unconfigured_imports_are_full_image_noop(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_api_hashing_cave(tmp_path)
    original_bytes = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = APIHashingPass(config={"api_list": ["not_an_import_in_this_fixture"]}).apply(binary)
        binary.save()

    expect(result["imports_hashed"] == 0, f"unconfigured imports were hashed: {result!r}")
    expect(result["imports_skipped"] > 0, f"fixture did not exercise an unconfigured import: {result!r}")
    expect(binary_path.read_bytes() == original_bytes, "unconfigured API hashing changed Mach-O image bytes")
    expect(
        _execute_x86_64_macho(binary_path) == original_result == (0, "", ""),
        "unconfigured API hashing changed native execution",
    )


@pytest.mark.integration
def test_macho_x86_64_api_hashing_partial_callsite_failure_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_api_hashing_cave(tmp_path)
    original_bytes = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    write_attempts: list[tuple[int, int]] = []
    injected_addresses: set[int] = set()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        original_write_bytes = binary.write_bytes

        def partial_callsite_write(address: int, data: bytes) -> bool:
            if address not in injected_addresses and len(data) in {5, 6} and data.startswith(b"\xe8"):
                write_attempts.append((address, len(data)))
                injected_addresses.add(address)
                expect(
                    original_write_bytes(address, data[:2]),
                    "could not inject the partial Mach-O API call-site write",
                )
                return False
            return original_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_callsite_write)
        mutation_pass = APIHashingPass(config={"api_list": ["malloc", "free"]})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        write_attempts,
        "Mach-O API hashing did not reach a call-site write for partial-write injection",
    )
    expect(result["imports_hashed"] == 0, f"partially written API hashing was reported as committed: {result!r}")
    expect(not mutation_pass.get_records(), "partial API call-site write retained mutation records")
    expect(binary_path.read_bytes() == original_bytes, "API hashing rollback did not restore the full Mach-O image")
    expect(
        _execute_x86_64_macho(binary_path) == original_result == (0, "", ""),
        "API hashing rollback changed native execution",
    )


@pytest.mark.integration
def test_macho_x86_64_api_hashing_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_api_hashing_cave(tmp_path)
    original_bytes = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    validations: list[dict[str, object]] = []

    def reject_validation(_binary: object, record: dict[str, object]) -> SimpleNamespace:
        validations.append(record)
        return SimpleNamespace(passed=False)

    mutation_pass = APIHashingPass(config={"api_list": ["malloc"]})
    mutation_pass._validation_manager = SimpleNamespace(validate_mutation=reject_validation)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(bool(validations), "validator did not inspect the Mach-O API-hashing record")
    expect(result["imports_hashed"] == 0, f"validator-rejected API hashing was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained API-hashing records")
    expect(binary_path.read_bytes() == original_bytes, "validator rejection did not restore the full Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "validator rollback changed native execution")


@pytest.mark.integration
def test_macho_x86_64_api_hashing_validator_exception_restores_full_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_api_hashing_cave(tmp_path)
    original_bytes = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    mutation_pass = APIHashingPass(config={"api_list": ["malloc"]})

    def fail_validation(_binary: object, _record: dict[str, object]) -> SimpleNamespace:
        raise OSError("injected validation failure")

    mutation_pass._validation_manager = SimpleNamespace(validate_mutation=fail_validation)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validator exception retained API-hashing records")
    expect(binary_path.read_bytes() == original_bytes, "validator exception did not restore the full Mach-O image")
    expect(
        _execute_x86_64_macho(binary_path) == original_result,
        "validator exception rollback changed native execution",
    )


def _build_x86_64_macho_for_data_flow(tmp_path: Path, *, unsafe_interrupt: bool = False) -> Path:
    source = tmp_path / "macho_x86_64_data_flow.c"
    unsafe_prefix = '    if (value < 0) __asm__ volatile("int3");\n' if unsafe_interrupt else ""
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) long transform(long value) {\n"
        + unsafe_prefix
        + '    __asm__ volatile("mov %0, %%rcx\\n\\tadd $7, %0" : "+r"(value) : : "rcx", "cc");\n'
        + "    return value;\n"
        "}\n"
        'int main(void) { puts("hello"); return transform(35) == 42 ? 0 : 1; }\n',
        encoding="utf-8",
    )
    binary = tmp_path / ("macho_x86_64_data_flow_unsafe" if unsafe_interrupt else "macho_x86_64_data_flow")
    run_command(
        [shutil.which("clang") or "clang", "-arch", "x86_64", "-O0", "-fno-inline", "-o", binary, source],
        check=True,
        text=True,
        timeout=30,
    )
    return binary


@pytest.mark.integration
def test_macho_x86_64_data_flow_mutation_preserves_native_observables(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    original = _build_x86_64_macho_for_data_flow(tmp_path)
    protected = tmp_path / "macho_x86_64_data_flow_mutated"
    shutil.copy2(original, protected)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        result = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261203}).apply(
            binary
        )
        binary.save()

    expect(
        result["mutations_applied"] > 0
        and _execute_x86_64_macho(original) == _execute_x86_64_macho(protected) == (0, "hello\n", ""),
        f"Mach-O data-flow mutation changed native observables: {result=}",
    )


@pytest.mark.integration
def test_macho_x86_64_data_flow_probability_zero_preserves_full_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()
    binary_path = _build_x86_64_macho_for_data_flow(tmp_path)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation = DataFlowMutationPass({"probability": 0.0, "max_mutations_per_function": 5, "seed": 20261203})
        result = mutation.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied Mach-O data-flow changes: {result!r}")
    expect(not mutation.get_records(), "probability=0 produced Mach-O data-flow records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == (0, "hello\n", ""), "probability=0 changed native output")


@pytest.mark.integration
def test_macho_x86_64_data_flow_rejects_unsupported_interrupt_without_writes(tmp_path: Path) -> None:
    _require_x86_64_macho_native()
    binary_path = _build_x86_64_macho_for_data_flow(tmp_path, unsafe_interrupt=True)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261203})
        result = mutation.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"function containing INT3 was mutated: {result!r}")
    expect(not mutation.get_records(), "unsupported-instruction rejection retained data-flow records")
    expect(
        binary_path.read_bytes() == original_image, "unsupported-instruction rejection changed the full Mach-O image"
    )
    expect(_execute_x86_64_macho(binary_path) == original_result == (0, "hello\n", ""))


@pytest.mark.integration
def test_macho_x86_64_data_flow_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()
    binary_path = _build_x86_64_macho_for_data_flow(tmp_path)
    original_image = binary_path.read_bytes()
    original_writes: dict[int, bytes] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address in original_writes and data == original_writes[address]:
                return original_write(address, data)
            original_writes.setdefault(address, binary.read_bytes(address, len(data)))
            expect(original_write(address, data[: len(data) // 2]), "could not inject partial Mach-O data-flow write")
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261203})
        result = mutation.apply(binary)
        binary.save()

    expect(original_writes, "the fixture did not reach a Mach-O data-flow write")
    expect(result["mutations_applied"] == 0, f"partial data-flow write was accepted: {result!r}")
    expect(not mutation.get_records(), "partial-write rollback retained Mach-O data-flow records")
    expect(binary_path.read_bytes() == original_image, "partial-write rollback changed the full Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == (0, "hello\n", ""), "partial-write rollback changed native output")


@pytest.mark.integration
def test_macho_x86_64_data_flow_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()
    original_path = _build_x86_64_macho_for_data_flow(tmp_path)
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-x86-64-data-flow-validation-rejection")
    working_path = session.start(original_path)
    validations: list[dict[str, object]] = []

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        mutation = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261203})
        mutation.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation.apply(binary)
        binary.save()

    expect(validations, "Mach-O x86-64 DataFlowMutation did not reach validation rejection")
    expect(result["mutations_applied"] == 0, f"validation-rejected mutation was counted: {result!r}")
    expect(not mutation.get_records(), "validation rejection retained Mach-O data-flow records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full Mach-O image")
    expect(_execute_x86_64_macho(working_path) == (0, "hello\n", ""))
    expect(session.cleanup(), "Mach-O x86-64 data-flow validation session cleanup failed")


@pytest.mark.integration
def test_macho_x86_64_data_flow_validation_exception_restores_full_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()
    original_path = _build_x86_64_macho_for_data_flow(tmp_path)
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "macho-x86-64-data-flow-validation-exception")
    working_path = session.start(original_path)
    validations: list[dict[str, object]] = []

    def raise_validation(_binary: Binary, record: dict[str, object]) -> SimpleNamespace:
        validations.append(record)
        raise RuntimeError("forced Mach-O x86-64 data-flow validation failure")

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        mutation = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261203})
        mutation.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=raise_validation,
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        with pytest.raises(RuntimeError, match="data-flow mutation validation failed") as validation_error:
            mutation.apply(binary)
        binary.save()

    expect(validations, "Mach-O x86-64 DataFlowMutation did not reach validation exception")
    expect(
        isinstance(validation_error.value.__cause__, RuntimeError)
        and str(validation_error.value.__cause__) == "forced Mach-O x86-64 data-flow validation failure",
        "validation exception did not preserve its original cause",
    )
    expect(not mutation.get_records(), "validation exception retained Mach-O data-flow records")
    expect(working_path.read_bytes() == original_image, "validation exception changed the full Mach-O image")
    expect(_execute_x86_64_macho(working_path) == (0, "hello\n", ""))
    expect(session.cleanup(), "Mach-O x86-64 data-flow exception session cleanup failed")


@pytest.mark.integration
def test_macho_x86_64_register_substitution_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")

    original = _build_x86_64_macho(tmp_path)
    protected = tmp_path / "macho_x86_64_register_substituted"
    shutil.copy2(original, protected)
    randomness.seed(1)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        result = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 3}).apply(binary)
        binary.save()

    signed = CodeSigner().sign(protected, adhoc=True)
    original_result = _execute_x86_64_macho(original)
    substituted_result = _execute_x86_64_macho(protected)
    expect(signed and result["mutations_applied"] > 0 and original_result == substituted_result == (0, "hello\n", ""))


@pytest.mark.integration
def test_macho_x86_64_register_substitution_without_candidates_leaves_image_unchanged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_for_register_substitution_without_candidates(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    mutation_pass = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 3})
    write_attempts: list[tuple[int, bytes]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        transform = next(
            function
            for function in binary.get_functions()
            if str(function.get("name", "")).rsplit(".", maxsplit=1)[-1].lstrip("_") == "transform"
        )
        instructions = binary.get_function_disasm(int(transform["addr"]))
        arch_family, bits = binary.get_arch_family()
        arch = "x64" if arch_family == "x86" and bits == _MACHO_X86_64_BITS else arch_family
        expect(
            not mutation_pass._find_substitution_candidates(
                instructions,
                arch,
                binary_format=binary.get_arch_info().get("format"),
            ),
            f"no-candidate fixture exposed an unsafe register substitution: {instructions!r}",
        )
        real_write_bytes = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            write_attempts.append((address, bytes(data)))
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "get_functions", lambda: [transform])
        monkeypatch.setattr(binary, "write_bytes", track_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"no-candidate Mach-O function was mutated: {result!r}")
    expect(result["registers_substituted"] == 0, f"no-candidate Mach-O function changed registers: {result!r}")
    expect(not mutation_pass.get_records(), "no-candidate Mach-O function retained mutation records")
    expect(not write_attempts, f"no-candidate Mach-O function attempted writes: {write_attempts!r}")
    expect(binary_path.read_bytes() == original_image, "no-candidate register substitution changed the full image")
    expect(
        _execute_x86_64_macho(binary_path) == original_result == (0, "", ""),
        "no-candidate register substitution changed native Mach-O execution",
    )


@pytest.mark.integration
def test_macho_x86_64_register_substitution_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    mutation_pass = RegisterSubstitutionPass({"probability": 0.0, "max_substitutions_per_function": 3})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        _function, _instructions, _selected, _prepared = _macho_x86_64_register_substitution_plan(binary, mutation_pass)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 changed Mach-O x86-64 registers: {result!r}")
    expect(result["registers_substituted"] == 0, f"probability=0 substituted Mach-O x86-64 registers: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O x86-64 register-substitution records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O x86-64 image")
    expect(
        _execute_x86_64_macho(binary_path) == original_result,
        "probability=0 changed native Mach-O x86-64 execution",
    )


@pytest.mark.integration
def test_macho_x86_64_register_substitution_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_x86_64_macho_native()

    original = _build_x86_64_macho(tmp_path)
    protected = tmp_path / "macho_x86_64_register_substitution_partial_write"
    shutil.copy2(original, protected)
    original_image = protected.read_bytes()
    original_result = _execute_x86_64_macho(original)
    partial_writes: list[tuple[int, int]] = []

    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 3})
        random_state = randomness.getstate()
        randomness.seed(0)
        try:
            function, instructions, selected, prepared = _macho_x86_64_register_substitution_plan(
                binary,
                mutation_pass,
                require_partial_write=True,
            )
        finally:
            randomness.setstate(random_state)
        first_instruction = prepared[0][0]
        first_address = int(first_instruction["addr"])
        real_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if address == first_address and data != current and not partial_writes:
                differing_offset = next(
                    index for index, (old, new) in enumerate(zip(current, data, strict=True)) if old != new
                )
                partial_size = differing_offset + 1
                expect(partial_size < len(data), "register-substitution partial write did not leave a suffix")
                partial_writes.append((address, len(data)))
                expect(
                    real_write_bytes(address, data[:partial_size]),
                    "could not inject a partial Mach-O x86-64 register-substitution write",
                )
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)

        def select_single_candidate(_binary: Binary, _functions: list[dict[str, object]], _arch: str):
            return [(function, instructions, [selected])]

        monkeypatch.setattr(mutation_pass, "_select_candidates", select_single_candidate)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "Mach-O x86-64 register-substitution fixture did not attempt a transformed write")
    expect(result["mutations_applied"] == 0, f"partial register substitution was counted: {result!r}")
    expect(result["registers_substituted"] == 0, f"partial register substitution was counted as a register: {result!r}")
    expect(not mutation_pass.get_records(), "partial register-substitution rollback retained mutation records")
    expect(protected.read_bytes() == original_image, "partial write changed the full Mach-O x86-64 image")
    expect(
        _execute_x86_64_macho(protected) == original_result,
        "partial-write rollback changed native Mach-O x86-64 execution",
    )


@pytest.mark.integration
def test_macho_x86_64_register_substitution_validation_rejection_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_x86_64_macho_native()

    original = _build_x86_64_macho(tmp_path)
    session = MorphSession(tmp_path / "macho-x86-64-register-substitution-validation-rollback")
    working = session.start(original)
    original_image = working.read_bytes()
    original_result = _execute_x86_64_macho(original)
    validation_calls: list[dict[str, object]] = []

    with Binary(working, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 3})
        function, instructions, selected, _prepared = _macho_x86_64_register_substitution_plan(binary, mutation_pass)

        def select_single_candidate(_binary: Binary, _functions: list[dict[str, object]], _arch: str):
            return [(function, instructions, [selected])]

        monkeypatch.setattr(mutation_pass, "_select_candidates", select_single_candidate)
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validation_calls.append(record)
                or SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )
        result = mutation_pass.run(binary)
        binary.save()

    expect(validation_calls, "register substitution did not reach the rejecting validator")
    expect(
        all(record["original_bytes"] != record["mutated_bytes"] for record in validation_calls),
        "register-substitution validation did not inspect changed instruction bytes",
    )
    expect(result["mutations_applied"] == 0, f"rejected register substitutions were counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained register-substitution records")
    expect(working.read_bytes() == original_image, "validation rejection changed the full Mach-O x86-64 image")
    expect(
        _execute_x86_64_macho(working) == original_result,
        "validation-rejection rollback changed native Mach-O x86-64 execution",
    )


@pytest.mark.integration
def test_macho_x86_64_pattern_substitution_preserves_native_observables(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    original = _build_x86_64_macho(tmp_path)
    protected = tmp_path / "macho_x86_64_pattern_substituted"
    shutil.copy2(original, protected)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        result = PatternSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 20, "seed": 1337}
        ).apply(binary)
        binary.save()

    original_result = _execute_x86_64_macho(original)
    substituted_result = _execute_x86_64_macho(protected)
    expect(result["mutations_applied"] > 0 and original_result == substituted_result == (0, "hello\n", ""))


@pytest.mark.integration
def test_macho_x86_64_pattern_substitution_preserves_live_carry_and_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()

    original_path = _build_x86_64_macho_for_pattern_substitution(tmp_path)
    protected_path = tmp_path / "macho_x86_64_pattern_substitution_mutated"
    shutil.copy2(original_path, protected_path)
    original_image = protected_path.read_bytes()
    original_result = _execute_x86_64_macho(original_path)
    expected_output = (
        "0000000000000000:0000000000000001:0\n"
        "0000000000000001:0000000000000002:0\n"
        "7fffffffffffffff:8000000000000000:0\n"
        "fffffffffffffffe:ffffffffffffffff:0\n"
        "ffffffffffffffff:0000000000000000:1\n"
    )
    expect(original_result == (0, expected_output, ""), f"unexpected original Mach-O observables: {original_result!r}")

    with Binary(protected_path, writable=True) as binary:
        binary.analyze("aa")
        target = _macho_x86_64_pattern_substitution_target(binary)
        function_address = int(target.get("offset", target["addr"]))
        instructions = binary.get_function_disasm(function_address)
        carry_sensitive_add = next(
            int(instruction.get("offset", instruction["addr"]))
            for instruction in instructions
            if instruction.get("disasm", "").lower().replace(" ", "") == "addr8,1"
        )
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        mutation_pass = PatternSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 20, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(result["mutations_applied"] > 0, f"Mach-O pattern substitution made no safe changes: {result!r}")
    expect(records and all(record.start_address != carry_sensitive_add for record in records))
    mutated_result = _execute_x86_64_macho(protected_path)
    expect(
        mutated_result == original_result,
        f"Mach-O pattern substitution changed carry-sensitive outputs: {original_result!r} != {mutated_result!r}",
    )
    expect(protected_path.read_bytes() != original_image, "Mach-O pattern substitution changed no image bytes")


@pytest.mark.integration
def test_macho_x86_64_pattern_substitution_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_for_pattern_substitution(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = PatternSubstitutionPass(
            {"probability": 0.0, "max_substitutions_per_function": 20, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 changed Mach-O pattern substitutions: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O pattern substitution records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "probability=0 changed Mach-O observables")


@pytest.mark.integration
def test_macho_x86_64_pattern_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_for_pattern_substitution(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = _macho_x86_64_pattern_substitution_target(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        real_write_bytes = binary.write_bytes
        partial_writes: list[tuple[int, int]] = []
        partial_original: bytes | None = None

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_original
            current = binary.read_bytes(address, len(data))
            if data == current:
                return real_write_bytes(address, data)
            if not partial_writes:
                partial_writes.append((address, len(data)))
                partial_original = current
                expect(len(data) > 1, "fixture did not reach a multi-byte PatternSubstitution write")
                expect(real_write_bytes(address, data[:1]), "could not inject the partial PatternSubstitution write")
                return False
            if address == partial_writes[0][0] and data == partial_original:
                return real_write_bytes(address, data)
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = PatternSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 20, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "fixture did not attempt a PatternSubstitution write")
    expect(result["mutations_applied"] == 0, f"partial PatternSubstitution write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial PatternSubstitution write retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial write changed the full Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "partial-write rollback changed Mach-O output")


@pytest.mark.integration
def test_macho_x86_64_pattern_substitution_validation_rejection_rolls_back_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()

    original_path = _build_x86_64_macho_for_pattern_substitution(tmp_path)
    original_image = original_path.read_bytes()
    original_result = _execute_x86_64_macho(original_path)
    session = MorphSession(tmp_path / "macho-x86-64-pattern-substitution-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = PatternSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 20, "seed": 1337})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        target = _macho_x86_64_pattern_substitution_target(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "Mach-O PatternSubstitution did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"rejected PatternSubstitution was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained PatternSubstitution records")
    expect(working_path.read_bytes() == original_image, "validator rejection changed the full Mach-O image")
    expect(_execute_x86_64_macho(working_path) == original_result, "validator rejection changed Mach-O output")


@pytest.mark.integration
def test_macho_x86_64_string_obfuscation_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")

    original = _build_x86_64_macho(tmp_path)
    protected = tmp_path / "macho_x86_64_string_obfuscated"
    with MorphEngine(config={"seed": 1337}) as engine:
        engine.load_binary(original).analyze("aa")
        engine.add_mutation(
            StringObfuscationPass({"probability": 1.0, "encoding": "xor", "max_strings_per_section": 1})
        )
        result = engine.run()
        engine.save(protected)

    original_result = _execute_x86_64_macho(original)
    obfuscated_result = _execute_x86_64_macho(protected)
    pass_result = result["pass_results"]["StringObfuscation"]
    expect(
        pass_result["mutations_applied"] == 1
        and b"macho-x86-64-string-evidence" not in protected.read_bytes()
        and b"hello" in protected.read_bytes()
        and CodeSigner().verify(protected)
        and original_result == obfuscated_result == (0, "hello\n", "")
    )


@pytest.mark.integration
def test_macho_x86_64_string_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_x86_64_macho_native()
    binary_path = _build_x86_64_macho(tmp_path)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = StringObfuscationPass({"probability": 0.0, "seed": 1337}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability-zero Mach-O StringObfuscation mutated: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability-zero Mach-O StringObfuscation changed the image")


@pytest.mark.integration
def test_macho_x86_64_string_obfuscation_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()
    binary_path = _build_x86_64_macho(tmp_path)
    original_image = binary_path.read_bytes()
    partial_writes: list[int] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if data != current and not partial_writes:
                partial_writes.append(address)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        ).apply(binary)
        binary.save()

    expect(partial_writes, "the Mach-O fixture produced no string write to interrupt")
    expect(result["mutations_applied"] == 0, f"partial Mach-O StringObfuscation was counted: {result!r}")
    expect(binary_path.read_bytes() == original_image, "partial Mach-O StringObfuscation write was not rolled back")


@pytest.mark.integration
def test_macho_x86_64_string_obfuscation_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()
    binary_path = _build_x86_64_macho(tmp_path)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda *_args: SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"rejected Mach-O StringObfuscation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained Mach-O StringObfuscation records")
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the full Mach-O image")


@pytest.mark.integration
def test_macho_x86_64_string_obfuscation_validator_exception_restores_full_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()
    binary_path = _build_x86_64_macho(tmp_path)
    original_image = binary_path.read_bytes()

    def reject_by_exception(*_args: object) -> None:
        raise RuntimeError("injected Mach-O x86-64 StringObfuscation validator failure")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = StringObfuscationPass(
            {"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=reject_by_exception,
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"validator exception mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator exception retained Mach-O StringObfuscation records")
    expect(binary_path.read_bytes() == original_image, "validator exception changed the full Mach-O image")


@pytest.mark.integration
def test_macho_x86_64_stack_strings_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")

    original = _build_x86_64_macho_with_stack_cave(tmp_path)
    protected = tmp_path / "macho_x86_64_stack_strings_protected"
    shutil.copy2(original, protected)
    randomness.seed(1337)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        result = StackStringsPass(
            {"probability": 1.0, "max_strings": 1, "encoding": "xor_single", "interleave_junk": False}
        ).apply(binary)
        binary.save()

    signed = CodeSigner().sign(protected, adhoc=True)
    original_result = _execute_x86_64_macho(original)
    protected_result = _execute_x86_64_macho(protected)
    expect(
        signed
        and CodeSigner().verify(protected)
        and result["mutations_applied"] == 1
        and b"stack-macho-native-evidence" not in protected.read_bytes()
        and original_result == protected_result == (0, "stack-macho-native-evidence\n", "")
    )


@pytest.mark.integration
def test_macho_x86_64_anti_disassembly_preserves_native_observables(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    original = _build_x86_64_macho_with_anti_disassembly_cave(tmp_path)
    protected = tmp_path / "macho_x86_64_anti_disassembly_protected"
    shutil.copy2(original, protected)
    original_result = _execute_x86_64_macho(original)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 1337}).apply(binary)
        binary.save()

    signed = CodeSigner().sign(protected, adhoc=True)
    protected_result = _execute_x86_64_macho(protected)
    expect(
        signed
        and CodeSigner().verify(protected)
        and result["total_injections"] > 0
        and original_result == protected_result == (0, "144\n", "")
    )


@pytest.mark.integration
def test_macho_x86_64_anti_disassembly_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_anti_disassembly_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    expect(original_result == (0, "144\n", ""), f"unexpected original Mach-O behavior: {original_result!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = AntiDisassemblyPass({"probability": 0.0, "max_injections": 1, "seed": 1337})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_injections"] == 0, f"probability=0 injected an anti-disassembly decoy: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained anti-disassembly records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O image")

    signed = CodeSigner().sign(binary_path, adhoc=True)
    expect(signed and CodeSigner().verify(binary_path), "probability=0 Mach-O failed code-signature verification")
    expect(
        _execute_x86_64_macho(binary_path) == original_result,
        "probability=0 Mach-O changed native execution behavior",
    )


@pytest.mark.integration
def test_macho_x86_64_anti_disassembly_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_anti_disassembly_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    expect(original_result == (0, "144\n", ""), f"unexpected original Mach-O behavior: {original_result!r}")
    validation_calls: list[dict[str, object]] = []

    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 1337})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        )
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "validation rejection did not exercise an anti-disassembly injection")
    expect(result["total_injections"] == 0, f"rejected anti-disassembly injections were counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained anti-disassembly records")
    expect(binary_path.read_bytes() == original_image, "validation rejection did not restore the full Mach-O image")

    signed = CodeSigner().sign(binary_path, adhoc=True)
    expect(signed and CodeSigner().verify(binary_path), "rolled-back Mach-O failed code-signature verification")
    expect(
        _execute_x86_64_macho(binary_path) == original_result,
        "validation rejection changed original native Mach-O behavior",
    )


@pytest.mark.integration
def test_macho_x86_64_anti_disassembly_validation_exception_restores_native_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_anti_disassembly_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    validation_calls: list[dict[str, object]] = []

    def raise_validation_error(_binary: Binary, record: dict[str, object]) -> SimpleNamespace:
        validation_calls.append(record)
        raise RuntimeError("injected anti-disassembly validation failure")

    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 1337})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=raise_validation_error,
        )
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        with pytest.raises(RuntimeError, match="injected anti-disassembly validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "validation exception did not exercise an anti-disassembly injection")
    expect(not mutation_pass.get_records(), "validation exception retained anti-disassembly records")
    expect(binary_path.read_bytes() == original_image, "validation exception did not restore the full Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "validation exception changed native behavior")


@pytest.mark.integration
def test_macho_x86_64_anti_disassembly_partial_write_restores_native_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_anti_disassembly_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    partial_write_seen = False
    partial_address: int | None = None
    partial_original: bytes | None = None
    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 1337})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen, partial_address, partial_original
            current = binary.read_bytes(address, len(data))
            if data == current:
                return write_bytes(address, data)
            if not partial_write_seen:
                partial_write_seen = True
                partial_address = address
                partial_original = current
                expect(write_bytes(address, data[:1]), "could not inject the partial anti-disassembly write")
                return False
            if address == partial_address and data == partial_original:
                return write_bytes(address, data)
            return False

        binary.write_bytes = partial_write
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_write_seen, "the Mach-O fixture did not reach an anti-disassembly write")
    expect(result["total_injections"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial anti-disassembly write changed the full Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "partial write changed native behavior")


@pytest.mark.integration
def test_macho_x86_64_anti_disassembly_unverified_rollback_raises(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_anti_disassembly_cave(tmp_path)
    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 1337})
    partial_write_seen = False
    partial_address: int | None = None
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def fail_partial_and_restore(address: int, data: bytes) -> bool:
            nonlocal partial_write_seen, partial_address
            current = binary.read_bytes(address, len(data))
            if data == current:
                return write_bytes(address, data)
            if not partial_write_seen:
                partial_write_seen = True
                partial_address = address
                expect(write_bytes(address, data[:1]), "could not inject the partial anti-disassembly write")
                return False
            if address == partial_address:
                return False
            return False

        binary.write_bytes = fail_partial_and_restore
        with pytest.raises(MutationRollbackError, match="Failed to restore anti-disassembly cave bytes"):
            mutation_pass.apply(binary)

    expect(partial_write_seen, "the Mach-O fixture did not reach an anti-disassembly write")


@pytest.mark.integration
def test_macho_x86_64_opaque_predicates_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        arch = shutil.which("arch")
        if arch is None or run_command([arch, "-x86_64", "/usr/bin/true"], check=False).returncode:
            pytest.skip("x86-64 Mach-O execution requires Intel macOS or Rosetta")

    original = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    protected = tmp_path / "macho_x86_64_opaque_predicates_protected"
    shutil.copy2(original, protected)
    original_result = _execute_x86_64_macho(original)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261204}).apply(
            binary
        )
        binary.save()

    signed = CodeSigner().sign(protected, adhoc=True)
    protected_result = _execute_x86_64_macho(protected)
    expect(
        signed
        and CodeSigner().verify(protected)
        and result["mutations_applied"] > 0
        and original_result == protected_result
        and original_result[0] == 0
        and original_result[1] == "3\n23\n4653\n4625\n65\n4785\n"
        and original_result[2] == ""
    )


@pytest.mark.integration
def test_macho_x86_64_opaque_predicates_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    mutation_pass = OpaquePredicatePass({"probability": 0.0, "max_predicates_per_function": 1, "seed": 20261204})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 inserted Mach-O x86-64 opaque predicates: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O x86-64 opaque predicate records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O x86-64 image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "probability=0 changed native Mach-O execution")


@pytest.mark.integration
def test_macho_x86_64_opaque_predicates_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    write_attempts: list[tuple[int, int]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target = _macho_x86_64_opaque_predicate_target(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        real_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if data == current:
                return real_write_bytes(address, data)
            if not write_attempts:
                write_attempts.append((address, len(data)))
                expect(len(data) > 1, "Mach-O x86-64 opaque predicate did not issue a multi-byte write")
                expect(real_write_bytes(address, data[:1]), "could not inject a partial opaque predicate write")
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261204})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_attempts, "Mach-O x86-64 opaque predicate did not attempt a transformed write")
    expect(result["mutations_applied"] == 0, f"partial opaque predicate write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial opaque predicate write retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial write changed the full Mach-O x86-64 image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "partial-write rollback changed Mach-O execution")


@pytest.mark.integration
def test_macho_x86_64_opaque_predicates_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()

    original_path = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    original_image = original_path.read_bytes()
    original_result = _execute_x86_64_macho(original_path)
    session = MorphSession(tmp_path / "macho-x86-64-opaque-predicates-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261204})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aaa")
        target = _macho_x86_64_opaque_predicate_target(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [target])
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "Mach-O x86-64 opaque predicate did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"rejected opaque predicate was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained opaque predicate records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full Mach-O x86-64 image")
    expect(
        _execute_x86_64_macho(working_path) == original_result,
        "validation rejection changed native Mach-O x86-64 execution",
    )
    expect(session.cleanup(), "Mach-O x86-64 opaque predicate validation session cleanup failed")


@pytest.mark.integration
def test_macho_x86_64_control_flow_flattening_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        arch = shutil.which("arch")
        if arch is None or run_command([arch, "-x86_64", "/usr/bin/true"], check=False).returncode:
            pytest.skip("x86-64 Mach-O execution requires Intel macOS or Rosetta")

    original = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    protected = tmp_path / "macho_x86_64_control_flow_flattening_protected"
    shutil.copy2(original, protected)
    original_result = _execute_x86_64_macho(original)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        result = ControlFlowFlatteningPass(
            {
                "probability": 1.0,
                "seed": 7,
                "min_blocks_required": 3,
                "max_functions_to_flatten": 5,
                "opaque_density": 4,
            }
        ).apply(binary)
        binary.save()

    signed = CodeSigner().sign(protected, adhoc=True)
    protected_result = _execute_x86_64_macho(protected)
    expect(
        signed
        and CodeSigner().verify(protected)
        and result["mutations_applied"] > 0
        and original_result == protected_result
        and original_result == (0, "3\n23\n4653\n4625\n65\n4785\n", "")
    )


@pytest.mark.integration
def test_macho_x86_64_control_flow_flattening_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    mutation_pass = ControlFlowFlatteningPass(
        {
            "probability": 0.0,
            "seed": 7,
            "min_blocks_required": 3,
            "max_functions_to_flatten": 5,
            "opaque_density": 4,
        }
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 flattened Mach-O x86-64 code: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O x86-64 CFF records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O x86-64 image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "probability=0 changed native Mach-O execution")


@pytest.mark.integration
def test_macho_x86_64_control_flow_flattening_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    write_attempts: list[tuple[int, int]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        real_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if data == current:
                return real_write_bytes(address, data)
            if not write_attempts:
                write_attempts.append((address, len(data)))
                expect(len(data) > 1, "Mach-O x86-64 CFF fixture did not issue a multi-byte write")
                expect(real_write_bytes(address, data[:1]), "could not inject a partial Mach-O x86-64 CFF write")
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = ControlFlowFlatteningPass(
            {
                "probability": 1.0,
                "seed": 7,
                "min_blocks_required": 3,
                "max_functions_to_flatten": 5,
                "opaque_density": 4,
            }
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_attempts, "Mach-O x86-64 CFF fixture did not attempt a transformed write")
    expect(result["mutations_applied"] == 0, f"partial Mach-O x86-64 CFF write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial Mach-O x86-64 CFF write retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial write changed the full Mach-O x86-64 image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "partial-write rollback changed Mach-O execution")


@pytest.mark.integration
def test_macho_x86_64_control_flow_flattening_validation_rejection_rolls_back_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()

    original_path = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    original_image = original_path.read_bytes()
    original_result = _execute_x86_64_macho(original_path)
    session = MorphSession(tmp_path / "macho-x86-64-control-flow-flattening-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = ControlFlowFlatteningPass(
        {
            "probability": 1.0,
            "seed": 7,
            "min_blocks_required": 3,
            "max_functions_to_flatten": 5,
            "opaque_density": 4,
        }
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
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "Mach-O x86-64 CFF did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"rejected Mach-O x86-64 CFF was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained Mach-O x86-64 CFF records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full Mach-O x86-64 image")
    expect(
        _execute_x86_64_macho(working_path) == original_result,
        "validation rejection changed native Mach-O x86-64 execution",
    )
    expect(session.cleanup(), "Mach-O x86-64 CFF validation-rejection session cleanup failed")


@pytest.mark.integration
def test_macho_x86_64_short_jump_patching_preserves_flags(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        arch = shutil.which("arch")
        if arch is None or run_command([arch, "-x86_64", "/usr/bin/true"], check=False).returncode:
            pytest.skip("x86-64 Mach-O execution requires Intel macOS or Rosetta")

    original = _build_x86_64_macho_with_short_jump(tmp_path)
    protected = tmp_path / "macho_x86_64_short_jump_protected"
    shutil.copy2(original, protected)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        result = ShortJumpPatchingPass(config={"probability": 1.0, "seed": 1337}).apply(binary)
        binary.save()

    signed = CodeSigner().sign(protected, adhoc=True)
    original_result = _execute_x86_64_macho(original)
    protected_result = _execute_x86_64_macho(protected)
    expect(
        signed
        and CodeSigner().verify(protected)
        and result["total_patched"] == 1
        and original_result == protected_result == (0, "hello\n", "")
    )


@pytest.mark.integration
def test_macho_x86_64_short_jump_patching_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_short_jump(tmp_path)
    expect(CodeSigner().sign(binary_path, adhoc=True), "failed to sign original Mach-O short-jump fixture")
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = ShortJumpPatchingPass({"probability": 0.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_patched"] == 0, f"probability=0 patched Mach-O short jumps: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O short-jump records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete Mach-O short-jump image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "probability=0 changed Mach-O short-jump output")


@pytest.mark.integration
def test_macho_x86_64_short_jump_patching_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_short_jump(tmp_path)
    expect(CodeSigner().sign(binary_path, adhoc=True), "failed to sign original Mach-O short-jump fixture")
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    write_attempts: list[tuple[int, int]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        real_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if data == current:
                return real_write_bytes(address, data)
            if not write_attempts:
                write_attempts.append((address, len(data)))
                expect(len(data) > 1, "Mach-O short-jump patch did not issue a multi-byte write")
                expect(real_write_bytes(address, data[:1]), "could not inject a partial Mach-O short-jump write")
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_attempts, "Mach-O short-jump fixture did not attempt a transformed write")
    expect(result["total_patched"] == 0, f"partial Mach-O short-jump patch was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial Mach-O short-jump patch retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial write changed the full Mach-O short-jump image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "partial-write rollback changed Mach-O output")


@pytest.mark.integration
def test_macho_x86_64_short_jump_patching_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()

    original_path = _build_x86_64_macho_with_short_jump(tmp_path)
    expect(CodeSigner().sign(original_path, adhoc=True), "failed to sign original Mach-O short-jump fixture")
    original_image = original_path.read_bytes()
    original_result = _execute_x86_64_macho(original_path)
    session = MorphSession(tmp_path / "macho-x86-64-short-jump-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 1337})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "Mach-O short-jump patch did not reach validator rejection")
    expect(result["total_patched"] == 0, f"rejected Mach-O short-jump patch was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained Mach-O short-jump records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full Mach-O image")
    expect(_execute_x86_64_macho(working_path) == original_result, "validation rejection changed Mach-O output")
    expect(session.cleanup(), "Mach-O short-jump validation-rejection session cleanup failed")


@pytest.mark.integration
def test_macho_x86_64_function_outlining_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        arch = shutil.which("arch")
        if arch is None or run_command([arch, "-x86_64", "/usr/bin/true"], check=False).returncode:
            pytest.skip("x86-64 Mach-O execution requires Intel macOS or Rosetta")

    original = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    protected = tmp_path / "macho_x86_64_function_outlined"
    shutil.copy2(original, protected)
    original_result = _execute_x86_64_macho(original)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        result = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261204}).apply(binary)
        binary.save()

    signed = CodeSigner().sign(protected, adhoc=True)
    protected_result = _execute_x86_64_macho(protected)
    expect(
        signed
        and CodeSigner().verify(protected)
        and result["functions_outlined"] == 1
        and result["chunks_relocated"] > 0
        and original_result == protected_result,
        f"Mach-O function outlining changed native observables: {original_result=}, {protected_result=}, {result=}",
    )


@pytest.mark.integration
def test_macho_x86_64_function_outlining_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    mutation_pass = FunctionOutliningPass({"probability": 0.0, "max_functions": 1, "seed": 20261204})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["functions_outlined"] == 0 and result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O x86-64 FunctionOutlining records")
    expect(
        binary_path.read_bytes() == original_image,
        "probability=0 changed the complete Mach-O FunctionOutlining image",
    )
    expect(
        _execute_x86_64_macho(binary_path) == original_result,
        "probability=0 changed Mach-O FunctionOutlining output",
    )


@pytest.mark.integration
def test_macho_x86_64_function_outlining_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    pending_restores: dict[tuple[int, int], bytes] = {}
    partial_writes: list[tuple[int, int]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        real_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            key = (address, len(data))
            if pending_restores.get(key) == data and current != data:
                pending_restores.pop(key)
                return real_write_bytes(address, data)
            if current != data:
                expect(len(data) > 1, "Mach-O FunctionOutlining did not issue a multi-byte write")
                partial_length = max(1, len(data) // 2)
                pending_restores[key] = current
                partial_writes.append((address, len(data)))
                expect(
                    real_write_bytes(address, data[:partial_length]),
                    "could not inject a partial Mach-O FunctionOutlining write",
                )
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261204})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "Mach-O FunctionOutlining fixture did not attempt a transformed write")
    expect(result["functions_outlined"] == 0 and result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained Mach-O FunctionOutlining records")
    expect(binary_path.read_bytes() == original_image, "partial write changed the full Mach-O FunctionOutlining image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "partial-write rollback changed Mach-O output")


@pytest.mark.integration
def test_macho_x86_64_function_outlining_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261204})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "Mach-O FunctionOutlining did not reach validator rejection")
    expect(result["functions_outlined"] == 0 and result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "validation rejection retained Mach-O FunctionOutlining records")
    expect(binary_path.read_bytes() == original_image, "validation rejection changed the full Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "validation rejection changed Mach-O output")


@pytest.mark.integration
def test_macho_x86_64_function_outlining_validation_exception_restores_full_image(tmp_path: Path) -> None:
    _require_x86_64_macho_native()

    binary_path = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    original_image = binary_path.read_bytes()
    original_result = _execute_x86_64_macho(binary_path)
    validation_calls: list[dict[str, object]] = []

    def raise_validation(_binary: Binary, record: dict[str, object]) -> SimpleNamespace:
        validation_calls.append(record)
        raise RuntimeError("forced FunctionOutlining validation failure")

    mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261204})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=raise_validation,
        ),
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        with pytest.raises(RuntimeError, match="forced FunctionOutlining validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "Mach-O FunctionOutlining did not reach validation exception")
    expect(not mutation_pass.get_records(), "validation exception retained Mach-O FunctionOutlining records")
    expect(binary_path.read_bytes() == original_image, "validation exception changed the full Mach-O image")
    expect(_execute_x86_64_macho(binary_path) == original_result, "validation exception changed Mach-O output")


@pytest.mark.integration
def test_macho_x86_64_code_mobility_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        arch = shutil.which("arch")
        if arch is None or run_command([arch, "-x86_64", "/usr/bin/true"], check=False).returncode:
            pytest.skip("x86-64 Mach-O execution requires Intel macOS or Rosetta")

    original = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    protected = tmp_path / "macho_x86_64_code_mobile"
    shutil.copy2(original, protected)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 50, "seed": 20261204}).apply(binary)
        binary.save()

    signed = CodeSigner().sign(protected, adhoc=True)
    expect(
        signed
        and CodeSigner().verify(protected)
        and result["blocks_moved"] > 0
        and _execute_x86_64_macho(original) == _execute_x86_64_macho(protected),
        f"Mach-O code mobility changed native observables: {result=}",
    )


@pytest.mark.integration
def test_macho_x86_64_polymorphic_engine_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        arch = shutil.which("arch")
        if arch is None or run_command([arch, "-x86_64", "/usr/bin/true"], check=False).returncode:
            pytest.skip("x86-64 Mach-O execution requires Intel macOS or Rosetta")

    original = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path)
    protected = tmp_path / "macho_x86_64_polymorphic"
    shutil.copy2(original, protected)
    with Binary(protected, writable=True) as binary:
        binary.analyze("aa")
        result = PolymorphicEnginePass(
            {
                "seed": 20261204,
                "max_iterations": 3,
                "enable_virtualization": False,
                "enable_mobility": False,
                "enable_outlining": False,
            }
        ).apply(binary)
        binary.save()

    signed = CodeSigner().sign(protected, adhoc=True)
    expect(
        signed
        and CodeSigner().verify(protected)
        and result["mutations_applied"] > 0
        and _execute_x86_64_macho(original) == _execute_x86_64_macho(protected),
        f"Mach-O polymorphic engine changed native observables: {result=}",
    )


def _x86_64_substitution_config() -> dict[str, object]:
    return {
        "seed": 20261204,
        "force_different": True,
        "max_iterations": 3,
        "enable_pattern_substitution": False,
        "enable_dead_code": False,
        "enable_reordering": False,
        "enable_flattening": False,
        "enable_string_obfuscation": False,
        "enable_virtualization": False,
        "enable_mobility": False,
        "enable_outlining": False,
    }


@pytest.mark.integration
def test_macho_x86_64_polymorphic_engine_disabled_stages_are_full_file_noop(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("Mach-O x86-64 fixture construction requires macOS clang")
    fixture = _build_x86_64_macho_with_opaque_predicate_cave(tmp_path / "source")
    assert_disabled_profile_is_full_file_noop(fixture, tmp_path, "aaa")


@pytest.mark.integration
def test_macho_x86_64_polymorphic_engine_partial_write_restores_full_file(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("Mach-O x86-64 fixture construction requires macOS clang")
    fixture = _build_x86_64_macho_with_substitution_forms(tmp_path)
    assert_partial_write_restores_full_file(fixture, tmp_path, _x86_64_substitution_config(), None, "aaa")


@pytest.mark.integration
def test_macho_x86_64_polymorphic_engine_validator_exception_restores_full_file(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("Mach-O x86-64 fixture construction requires macOS clang")
    fixture = _build_x86_64_macho_with_substitution_forms(tmp_path)
    assert_validator_exception_restores_full_file(fixture, tmp_path, _x86_64_substitution_config(), None, "aaa")
