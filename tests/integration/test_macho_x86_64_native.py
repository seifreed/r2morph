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
from tests.utils.process import run_command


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


@pytest.mark.integration
@pytest.mark.parametrize("optimization", ["-O0", "-O2"])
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
def test_macho_x86_64_api_hashing_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")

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
def test_macho_x86_64_data_flow_mutation_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")

    clang = shutil.which("clang")
    if clang is None:
        raise FileNotFoundError("clang is required for the native Mach-O integration test")
    source = tmp_path / "macho_x86_64_data_flow.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) long transform(long value) {\n"
        '    __asm__ volatile("mov %0, %%rcx\\n\\tadd $7, %0" : "+r"(value) : : "rcx", "cc");\n'
        "    return value;\n"
        "}\n"
        'int main(void) { puts("hello"); return transform(35) == 42 ? 0 : 1; }\n',
        encoding="utf-8",
    )
    original = tmp_path / "macho_x86_64_data_flow"
    run_command(
        [clang, "-arch", "x86_64", "-O0", "-fno-inline", "-o", original, source],
        check=True,
        text=True,
        timeout=30,
    )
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
def test_macho_x86_64_pattern_substitution_preserves_native_observables(tmp_path: Path) -> None:
    if platform.system() != "Darwin":
        pytest.skip("x86-64 Mach-O execution requires macOS")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("native x86-64 Mach-O execution requires an Intel macOS host")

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
