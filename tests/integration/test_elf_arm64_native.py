import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_COMPILED_SEQUENCE_SOURCE = """#include <stdint.h>
typedef int (*call_target)(int);
__attribute__((noinline)) static int direct_target(int value) {
    return value * 3 + 5;
}
__attribute__((noinline)) static int indirect_target(int value) {
    return (value ^ 21) - 2;
}
__attribute__((noinline)) static int caller_saved_temporary(int value) {
    int result;
    __asm__ volatile("mov w9, %w1\\n\\tmov %w0, w9" : "=r"(result) : "r"(value) : "x9");
    return result;
}
static call_target volatile selected_target = indirect_target;
__attribute__((noinline)) static int composed(int value) {
    uint32_t table[4] = {3, 5, 7, 11};
    int loaded = (int)table[value & 3];
    int result = caller_saved_temporary(selected_target(direct_target(value + loaded)));
    for (int index = 0; index < 2; ++index) {
        result += index;
    }
    return (result ^ 42) & 127;
}
int main(void) {
    return composed(1);
}
"""
_AARCH64_LINUX_STARTUP_SOURCE = """.text
.global _start
.type _start,%function
.extern main
_start:
    bl main
    mov x8, #93
    svc #0
"""
_AARCH64_INSTRUCTION_SIZE = 4
_LSL_X2_BOUNDARY_CASE_COUNT = 3


def _build_arm64_elf(
    tmp_path: Path,
    complex_fixture: bool = False,
    operation_fixture: bool = False,
    unsafe_fixture: bool = False,
    register_fixture: bool = False,
) -> Path:
    if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
        compiler = shutil.which("aarch64-linux-gnu-gcc")
    else:
        compiler = shutil.which("cc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("an AArch64 assembler compiler is required for the ELF AArch64 differential fixture")
    source = tmp_path / "arm64_exit.S"
    basic_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov w8, #93\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov w1, #0x40\n"
        "    mov w1, w1\n"
        "    sub w1, w1, #22\n"
        "    mov w0, w1\n"
        "    ret\n"
        ".size _start, .-_start\n"
    )
    complex_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov w8, #93\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov w1, #0x40\n"
        "    mov w2, w1\n"
        "    mov w3, w3\n"
        "    cmp w2, #0\n"
        "    b.eq zero\n"
        "    sub w1, w1, #22\n"
        "    b done\n"
        "zero:\n"
        "    sub w1, w1, #22\n"
        "done:\n"
        "    mov w0, w1\n"
        "    ret\n"
        ".size _start, .-_start\n"
    )
    operation_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov w8, #93\n"
        "    svc #0\n"
        ".size _start, .-_start\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov w1, #42\n"
        "    cbz w1, alternate\n"
        "    mov w1, w1\n"
        "    mov x2, x2\n"
        "    nop\n"
        "    b done\n"
        "alternate:\n"
        "    mov w1, w1\n"
        "done:\n"
        "    mov w0, w1\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    unsafe_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov w8, #93\n"
        "    svc #0\n"
        ".size _start, .-_start\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov w0, #42\n"
        "    ret\n"
        "    br x3\n"
        ".size compute, .-compute\n"
    )
    fixture_source = (
        unsafe_source
        if unsafe_fixture
        else operation_source if operation_fixture else complex_source if complex_fixture else basic_source
    )
    if register_fixture:
        fixture_source = fixture_source.replace("w1", "w9")
    source.write_text(fixture_source, encoding="ascii")
    binary_path = tmp_path / "arm64_elf"
    command = [
        compiler,
        "-nostdlib",
        "-static",
        "-Wl,-e,_start",
        "-x",
        "assembler",
        "-o",
        str(binary_path),
        str(source),
    ]
    run_command(command, check=True, text=True)
    return binary_path


def _build_arm64_string_elf(tmp_path: Path, *, include_static_reference: bool = False) -> Path:
    compiler = shutil.which("aarch64-linux-gnu-gcc")
    compiler_args: list[str] = []
    uses_gnu_cross_compiler = compiler is not None
    if compiler is None:
        compiler = shutil.which("clang")
        if compiler is None:
            raise RuntimeError("aarch64-linux-gnu-gcc or clang is required for the ELF AArch64 string fixture")
        compiler_args = ["--target=aarch64-linux-gnu", "-fuse-ld=lld"]
    source = tmp_path / "arm64_string.S"
    reference_data = (
        ".globl arm64_referenced_string\n"
        "arm64_referenced_string:\n"
        '.asciz "arm64-referenced-string-evidence"\n'
        ".data\n"
        ".xword arm64_referenced_string\n"
        if include_static_reference
        else ""
    )
    source.write_text(
        ".section .rodata\n"
        '.asciz "arm64-unreferenced-string-evidence"\n'
        f"{reference_data}"
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    mov x0, #42\n"
        "    mov x8, #93\n"
        "    svc #0\n"
        ".size _start, .-_start\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "arm64_string"
    if include_static_reference and uses_gnu_cross_compiler:
        # GNU ld's ELF spelling is supported by the Ubuntu cross-linker used in CI.
        link_base_args = ["-Wl,-Ttext-segment=0"]
    elif include_static_reference:
        # The local Clang fallback is explicitly paired with LLD.
        link_base_args = ["-Wl,--image-base=0"]
    else:
        link_base_args = []
    run_command(
        [
            compiler,
            *compiler_args,
            "-nostdlib",
            "-static",
            *link_base_args,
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


@pytest.mark.parametrize(
    ("compiler_paths", "expected_link_flag"),
    [
        ({"aarch64-linux-gnu-gcc": "/usr/bin/aarch64-linux-gnu-gcc"}, "-Wl,-Ttext-segment=0"),
        ({"clang": "/usr/bin/clang"}, "-Wl,--image-base=0"),
    ],
)
def test_arm64_string_fixture_selects_linker_specific_base_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    compiler_paths: dict[str, str],
    expected_link_flag: str,
) -> None:
    commands: list[list[str | Path]] = []

    monkeypatch.setattr(shutil, "which", compiler_paths.get)

    def capture_command(command: list[str | Path], **kwargs: object) -> None:
        commands.append(command)

    monkeypatch.setattr("tests.integration.test_elf_arm64_native.run_command", capture_command)

    _build_arm64_string_elf(tmp_path, include_static_reference=True)

    expect(len(commands) == 1 and expected_link_flag in commands[0])


def _build_arm64_expansion_elf(
    tmp_path: Path,
    complex_fixture: bool = False,
    zero_register_fixture: bool = False,
    zero_immediate_fixture: bool = False,
    arithmetic_fixture: bool | str = False,
) -> Path:
    if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
        compiler = shutil.which("aarch64-linux-gnu-gcc")
    else:
        compiler = shutil.which("cc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("an AArch64 assembler compiler is required for the expansion fixture")
    source = tmp_path / "arm64_expansion.S"
    basic_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov w8, #93\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov w1, #20\n"
        "    mov w2, w1\n"
        "    lsl w1, w1, #1\n"
        "    add w1, w1, #2\n"
        "    mov w3, w2\n"
        "    mov w0, w1\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    complex_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov w8, #93\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov w1, #20\n"
        "    mov w2, w1\n"
        "    mov w3, w3\n"
        "    cmp w2, #0\n"
        "    b.eq zero\n"
        "    lsl w1, w1, #1\n"
        "    b done\n"
        "zero:\n"
        "    lsl w1, w1, #1\n"
        "done:\n"
        "    add w1, w1, #2\n"
        "    mov w0, w1\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    zero_register_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov x8, #93\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov x3, #1\n"
        "    cmp x3, #0\n"
        "    mov x2, xzr\n"
        "    mrs x4, nzcv\n"
        "    mov x5, #0x20000000\n"
        "    cmp x4, x5\n"
        "    b.ne fail\n"
        "    cmp x2, #0\n"
        "    b.ne fail\n"
        "    mov x0, #42\n"
        "    ret\n"
        "fail:\n"
        "    mov x0, #99\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    zero_immediate_source = zero_register_source.replace("mov x2, xzr", "mov x2, #0")
    arithmetic_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov x8, #93\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov x2, #20\n"
        "    add x2, x2, #1\n"
        "    sub x2, x2, #1\n"
        "    cmp x2, #20\n"
        "    b.ne fail\n"
        "    mov x0, #42\n"
        "    ret\n"
        "fail:\n"
        "    mov x0, #99\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    lsl_x2_source = (
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov x8, #93\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov x2, #0x4000000000000000\n"
        "    mov x4, #0x20000000\n"
        "    mov x5, #1\n"
        "    cmp x5, #0\n"
        "    lsl x2, x2, #1\n"
        "    mrs x3, nzcv\n"
        "    cmp x3, x4\n"
        "    b.ne fail\n"
        "    mov x6, #0x8000000000000000\n"
        "    cmp x2, x6\n"
        "    b.ne fail\n"
        "    mov x2, #0x8000000000000000\n"
        "    lsl x2, x2, #1\n"
        "    cbnz x2, fail\n"
        "    mov x2, #0x7fffffffffffffff\n"
        "    lsl x2, x2, #1\n"
        "    mov x4, #-2\n"
        "    cmp x2, x4\n"
        "    b.ne fail\n"
        "    mov x0, #42\n"
        "    ret\n"
        "fail:\n"
        "    mov x0, #99\n"
        "    ret\n"
        ".size compute, .-compute\n"
    )
    if zero_register_fixture:
        fixture_source = zero_register_source
    elif zero_immediate_fixture:
        fixture_source = zero_immediate_source
    elif arithmetic_fixture == "lsl_x2":
        fixture_source = lsl_x2_source
    elif arithmetic_fixture:
        fixture_source = arithmetic_source
    elif complex_fixture:
        fixture_source = complex_source
    else:
        fixture_source = basic_source
    source.write_text(fixture_source, encoding="ascii")
    binary_path = tmp_path / "arm64_expansion"
    run_command(
        [compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        text=True,
    )
    return binary_path


def _run_arm64(binary_path: Path):
    if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
        emulator = shutil.which("qemu-aarch64")
        if emulator is None:
            raise RuntimeError("qemu-aarch64 is required for the ELF AArch64 differential fixture")
        return run_command([emulator, binary_path], text=True, timeout=30)
    return run_command([binary_path], text=True, timeout=30)


def _build_arm64_compiled_sequence(tmp_path: Path) -> Path:
    source = tmp_path / "arm64_compiled_sequence.c"
    source.write_text(_COMPILED_SEQUENCE_SOURCE, encoding="ascii")
    if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
        compiler = shutil.which("aarch64-linux-gnu-gcc")
    else:
        compiler = shutil.which("cc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("a native AArch64 C compiler is required for the compiled differential fixture")
    binary_path = tmp_path / "arm64_compiled_sequence"
    if platform.system() == "Linux":
        object_path = tmp_path / "arm64_compiled_sequence.o"
        startup_source = tmp_path / "arm64_startup.S"
        startup_object = tmp_path / "arm64_startup.o"
        startup_source.write_text(_AARCH64_LINUX_STARTUP_SOURCE, encoding="ascii")
        compile_flags = [
            "-O0",
            "-ffreestanding",
            "-fno-pie",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-ffunction-sections",
            "-fdata-sections",
        ]
        run_command([compiler, *compile_flags, "-c", "-o", object_path, source], check=True, text=True)
        run_command([compiler, "-c", "-o", startup_object, startup_source], check=True, text=True)
        run_command(
            [
                compiler,
                "-nostdlib",
                "-static",
                "-Wl,-e,_start,--gc-sections",
                "-o",
                binary_path,
                startup_object,
                object_path,
            ],
            check=True,
            text=True,
        )
        return binary_path
    run_command(
        [
            compiler,
            "-O0",
            "-static",
            "-fno-pie",
            "-no-pie",
            "-ffunction-sections",
            "-fdata-sections",
            "-Wl,--gc-sections",
            "-o",
            binary_path,
            source,
        ],
        check=True,
        text=True,
    )
    return binary_path


def _require_arm64_execution() -> None:
    if platform.system() == "Linux" and (
        platform.machine().lower() in {"aarch64", "arm64"}
        or (
            platform.machine().lower() in {"x86_64", "amd64"}
            and shutil.which("aarch64-linux-gnu-gcc")
            and shutil.which("qemu-aarch64")
        )
    ):
        return
    pytest.skip("ELF AArch64 differential execution requires Linux AArch64 or Linux qemu-aarch64")


def test_elf_arm64_nop_insertion_preserves_native_exit_code(tmp_path: Path) -> None:
    _require_arm64_execution()

    outcomes = {}
    for fixture_name, fixture_options, expected_forms in (
        ("basic", {}, {"mov w1, w1"}),
        ("branch-layout", {"complex_fixture": True}, {"mov w3, w3"}),
        (
            "self-operation-forms",
            {"operation_fixture": True},
            {"mov w1, w1", "mov x2, x2", "nop"},
        ),
    ):
        fixture_dir = tmp_path / fixture_name
        fixture_dir.mkdir()
        binary_path = _build_arm64_elf(fixture_dir, **fixture_options)
        original = _run_arm64(binary_path)

        with Binary(binary_path, writable=True) as binary:
            binary.analyze()
            mutation_pass = NopInsertionPass(config={"max_nops_per_function": 8, "probability": 1.0, "seed": 1337})
            result = mutation_pass.apply(binary)
            records = mutation_pass.get_records()

        mutated = _run_arm64(binary_path)
        outcomes[fixture_name] = {
            "mutations_applied": result["mutations_applied"],
            "original_forms": sorted({record.original_disasm.lower() for record in records}),
            "expected_forms": sorted(expected_forms),
            "expected_forms_mutated": expected_forms.issubset({record.original_disasm.lower() for record in records}),
            "original_observables": (original.returncode, original.stdout, original.stderr),
            "mutated_observables": (mutated.returncode, mutated.stdout, mutated.stderr),
        }

    expect(
        all(
            outcome["mutations_applied"] > 0
            and outcome["expected_forms_mutated"]
            and outcome["original_observables"] == outcome["mutated_observables"] == (42, "", "")
            for outcome in outcomes.values()
        ),
        f"native ELF ARM64 NOP insertion changed execution: {outcomes!r}",
    )


def test_elf_arm64_nop_insertion_probability_zero_is_a_noop(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_elf(tmp_path, operation_fixture=True)
    original = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = NopInsertionPass(config={"max_nops_per_function": 8, "probability": 0.0, "seed": 1337})
        result = mutation_pass.apply(binary)

    expect(
        result["mutations_applied"] == 0 and mutation_pass.get_records() == [] and binary_path.read_bytes() == original,
        f"zero-probability ELF ARM64 NOP pass modified the image: {result!r}",
    )


def test_elf_arm64_nop_insertion_rejects_unsafe_branch_without_writes(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_elf(tmp_path, unsafe_fixture=True)
    original = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = NopInsertionPass(config={"max_nops_per_function": 8, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)

    expect(
        result["mutations_applied"] == 0 and mutation_pass.get_records() == [] and binary_path.read_bytes() == original,
        f"unsafe ELF ARM64 branch candidate changed the image: {result!r}",
    )


def test_elf_arm64_nop_insertion_restores_partial_instruction_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_elf(tmp_path, register_fixture=True)
    original = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        instructions = [
            instruction
            for function in binary.get_functions()
            for instruction in binary.get_function_disasm(function["addr"])
        ]
        target = next(
            instruction for instruction in instructions if instruction.get("disasm", "").lower() == "mov w1, w1"
        )
        address = target["addr"]
        real_write_bytes = binary.write_bytes
        partial_failure = False

        def partial_write_once(write_address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if write_address == address and not partial_failure:
                partial_failure = True
                expect(real_write_bytes(write_address, data[:2]))
                return False
            return real_write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        mutation_pass = NopInsertionPass(config={"max_nops_per_function": 8, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)

    expect(
        partial_failure
        and result["mutations_applied"] == 0
        and mutation_pass.get_records() == []
        and binary_path.read_bytes() == original,
        f"partial ELF ARM64 instruction write was not restored: {result!r}",
    )


def test_elf_arm64_nop_insertion_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_arm64_execution()

    original_path = _build_arm64_elf(tmp_path)
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "arm64-nop-validation-rejection")
    working_path = session.start(original_path)

    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = NopInsertionPass(config={"max_nops_per_function": 8, "probability": 1.0, "seed": 1337})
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

    rejected_image = working_path.read_bytes()
    expect(result["mutations_applied"] == 0, f"rejected ELF ARM64 NOP mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "rejected ELF ARM64 NOP mutation retained a record")
    expect(rejected_image == original_image, "validator rejection did not restore the full ELF image")
    expect(session.cleanup(), "ELF ARM64 NOP validator-rejection session cleanup failed")


def test_elf_arm64_string_obfuscation_preserves_emulated_exit_code(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_string_elf(tmp_path)
    original = _run_arm64(binary_path)
    original_bytes = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = StringObfuscationPass(config={"probability": 1.0, "encoding": "rot13", "seed": 1337}).apply(binary)

    mutated = _run_arm64(binary_path)
    expect(result["mutations_applied"] > 0)
    expect(b"arm64-unreferenced-string-evidence" in original_bytes)
    expect(b"arm64-unreferenced-string-evidence" not in binary_path.read_bytes())
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF AArch64 string obfuscation changed emulated execution",
    )


def test_elf_arm64_string_obfuscation_changes_only_unreferenced_string_data(tmp_path: Path) -> None:
    binary_path = _build_arm64_string_elf(tmp_path, include_static_reference=True)
    original_image = binary_path.read_bytes()
    unreferenced_marker = b"arm64-unreferenced-string-evidence"
    referenced_marker = b"arm64-referenced-string-evidence"
    expect(unreferenced_marker in original_image and referenced_marker in original_image)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = StringObfuscationPass(
            config={"probability": 1.0, "encoding": "rot13", "max_strings_per_section": 100, "seed": 1337}
        ).apply(binary)
        binary.save()

    mutated_image = binary_path.read_bytes()
    expect(result["mutations_applied"] > 0, f"ELF AArch64 string candidate was not obfuscated: {result!r}")
    expect(unreferenced_marker not in mutated_image, "unreferenced ELF AArch64 marker remained in the image")
    expect(referenced_marker in mutated_image, "statically referenced ELF AArch64 marker was obfuscated")


def test_elf_arm64_string_obfuscation_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path = _build_arm64_string_elf(tmp_path)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = StringObfuscationPass(config={"probability": 0.0, "encoding": "rot13", "seed": 1337}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 changed ELF AArch64 strings: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF AArch64 image")


def test_elf_arm64_string_obfuscation_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _build_arm64_string_elf(tmp_path)
    original_image = binary_path.read_bytes()
    partial_writes: list[int] = []
    original_by_address: dict[int, bytes] = {}

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if address not in original_by_address and data != current:
                original_by_address[address] = current
                partial_writes.append(address)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]), "could not inject partial string write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = StringObfuscationPass(
            config={"probability": 1.0, "encoding": "xor", "max_strings_per_section": 100, "seed": 1337}
        ).apply(binary)
        binary.save()

    expect(partial_writes, "the ELF AArch64 fixture produced no string write to interrupt")
    expect(result["mutations_applied"] == 0, f"partial ELF AArch64 string write was counted: {result!r}")
    expect(binary_path.read_bytes() == original_image, "partial ELF AArch64 string write was not rolled back")


def test_elf_arm64_string_obfuscation_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    binary_path = _build_arm64_string_elf(tmp_path)
    original_image = binary_path.read_bytes()
    validation_calls: list[dict] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = StringObfuscationPass(
            config={"probability": 1.0, "encoding": "rot13", "max_strings_per_section": 100, "seed": 1337}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validation_calls.append(record)
                or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "validation did not inspect any ELF AArch64 string mutation")
    expect(result["mutations_applied"] == 0, f"rejected ELF AArch64 string mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "rejected ELF AArch64 string mutation retained records")
    expect(binary_path.read_bytes() == original_image, "validation rejection changed the complete ELF AArch64 image")


def test_elf_arm64_string_obfuscation_validator_exception_restores_full_image(tmp_path: Path) -> None:
    binary_path = _build_arm64_string_elf(tmp_path)
    original_image = binary_path.read_bytes()

    def reject_by_exception(*_args: object) -> None:
        raise RuntimeError("injected ELF AArch64 StringObfuscation validator failure")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        mutation_pass = StringObfuscationPass(
            config={"probability": 1.0, "encoding": "rot13", "max_strings_per_section": 100, "seed": 1337}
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
    expect(not mutation_pass.get_records(), "validator exception retained ELF AArch64 string records")
    expect(binary_path.read_bytes() == original_image, "validator exception changed the complete ELF AArch64 image")


def test_elf_arm64_instruction_substitution_preserves_native_exit_code(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_elf(tmp_path)
    original = _run_arm64(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = InstructionSubstitutionPass(
            config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        ).apply(binary)

    mutated = _run_arm64(binary_path)
    expect(
        result["mutations_applied"] > 0
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "native ELF ARM64 instruction substitution changed execution",
    )


def test_elf_arm64_instruction_substitution_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = InstructionSubstitutionPass(
            config={"max_substitutions_per_function": 1, "probability": 0.0, "seed": 1337}
        ).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 changed ELF ARM64 instructions: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF ARM64 image")
    mutated = _run_arm64(binary_path)
    expect(
        (mutated.returncode, mutated.stdout, mutated.stderr) == (original.returncode, original.stdout, original.stderr),
        "probability=0 changed native ELF ARM64 instruction-substitution execution",
    )


def test_elf_arm64_instruction_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)
    write_attempts: list[tuple[int, int]] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if not write_attempts:
                write_attempts.append((address, len(data)))
                expect(len(data) > 1, "ELF ARM64 substitution did not issue a multi-byte write")
                expect(write_bytes(address, data[:1]), "could not inject a partial ELF ARM64 instruction write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = InstructionSubstitutionPass(
            config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_attempts, "ELF ARM64 substitution did not attempt a write")
    expect(result["mutations_applied"] == 0, f"partial ELF ARM64 substitution was counted: {result!r}")
    expect(binary_path.read_bytes() == original_image, "partial write changed the full ELF ARM64 image")
    mutated = _run_arm64(binary_path)
    expect(
        (mutated.returncode, mutated.stdout, mutated.stderr) == (original.returncode, original.stdout, original.stderr),
        "partial-write rollback changed ELF ARM64 execution",
    )


def test_elf_arm64_instruction_substitution_validator_rejection_restores_full_image(
    tmp_path: Path,
) -> None:
    _require_arm64_execution()

    original_path = _build_arm64_elf(tmp_path)
    original_image = original_path.read_bytes()
    original = _run_arm64(original_path)
    session = MorphSession(tmp_path / "elf-arm64-substitution-validator-rollback")
    working_path = session.start(original_path)
    validation_calls: list[object] = []
    mutation_pass = InstructionSubstitutionPass(
        config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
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

    expect(validation_calls, "ELF ARM64 instruction substitution did not reach validation")
    expect(result["mutations_applied"] == 0, f"rejected ELF ARM64 substitution was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained ELF ARM64 substitution records")
    expect(working_path.read_bytes() == original_image, "validator rejection changed the full ELF ARM64 image")
    rejected = _run_arm64(working_path)
    expect(
        (rejected.returncode, rejected.stdout, rejected.stderr)
        == (original.returncode, original.stdout, original.stderr),
        "validator rejection changed ELF ARM64 execution",
    )
    expect(session.cleanup(), "ELF ARM64 substitution validation-rejection cleanup failed")


def test_elf_arm64_register_substitution_preserves_native_exit_code(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_elf(tmp_path)
    original = _run_arm64(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        pass_instance = RegisterSubstitutionPass(
            config={"max_substitutions_per_function": 1, "probability": 1.0, "seed": 1337}
        )
        result = pass_instance.apply(binary)

    mutated = _run_arm64(binary_path)
    expect(
        result["mutations_applied"] > 0
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "native ELF ARM64 register substitution changed execution: "
        f"original={original.returncode, original.stdout, original.stderr!r}; "
        f"mutated={mutated.returncode, mutated.stdout, mutated.stderr!r}; "
        f"result={result!r}; "
        f"mutations={[record.mutated_disasm for record in pass_instance.get_records()]!r}",
    )


def test_elf_arm64_complex_pass_sequence_preserves_native_exit_code(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_elf(tmp_path, complex_fixture=True)
    original = _run_arm64(binary_path)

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

    mutated = _run_arm64(binary_path)
    expect(
        all(result["mutations_applied"] > 0 for result in results)
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "complex ELF ARM64 mutation sequence changed native execution: "
        f"original={original.returncode, original.stdout, original.stderr!r}; "
        f"mutated={mutated.returncode, mutated.stdout, mutated.stderr!r}; "
        f"results={results!r}",
    )


def test_elf_arm64_constant_unfolding_zero_preserves_native_exit_code(tmp_path: Path) -> None:
    _require_arm64_execution()

    source = tmp_path / "arm64_constant.S"
    source.write_text(
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov w8, #93\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov w1, #0\n"
        "    add w1, w1, #42\n"
        "    mov w0, w1\n"
        "    ret\n"
        ".size _start, .-_start\n",
        encoding="ascii",
    )
    compiler = shutil.which("aarch64-linux-gnu-gcc") if platform.system() == "Linux" else shutil.which("cc")
    if compiler is None:
        raise RuntimeError("an AArch64 assembler compiler is required for the constant fixture")
    binary_path = tmp_path / "arm64_constant"
    run_command(
        [compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        text=True,
    )
    original = _run_arm64(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = ConstantUnfoldingPass(config={"probability": 1.0, "seed": 20260919}).apply(binary)

    mutated = _run_arm64(binary_path)
    expect(
        result["mutations_applied"] > 0
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        f"ARM64 constant unfolding changed native execution: {result=}",
    )


def test_elf_arm64_compiled_memory_and_call_sequence_preserves_native_exit_code(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_compiled_sequence(tmp_path)
    original = _run_arm64(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        results = (
            NopInsertionPass(config={"max_nops_per_function": 2, "probability": 1.0, "seed": 20260921}).apply(binary),
            InstructionSubstitutionPass(
                config={"max_substitutions_per_function": 2, "probability": 1.0, "seed": 20260921}
            ).apply(binary),
            RegisterSubstitutionPass(
                config={"max_substitutions_per_function": 2, "probability": 1.0, "seed": 20260921}
            ).apply(binary),
            ConstantUnfoldingPass(config={"probability": 1.0, "seed": 20260921}).apply(binary),
        )

    mutated = _run_arm64(binary_path)
    expect(
        all(result["mutations_applied"] > 0 for result in results[1:])
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr),
        "compiled ELF ARM64 memory/call composition changed native execution: "
        f"original={original.returncode, original.stdout, original.stderr!r}; "
        f"mutated={mutated.returncode, mutated.stdout, mutated.stderr!r}; results={results!r}",
    )


def test_elf_arm64_instruction_expansion_preserves_native_exit_code(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_expansion_elf(tmp_path)
    original = _run_arm64(binary_path)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = InstructionExpansionPass(
            config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20260923}
        ).apply(binary)

    mutated = _run_arm64(binary_path)
    expect(result["mutations_applied"] > 0)
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "ELF ARM64 instruction expansion changed native execution",
    )


def test_elf_arm64_instruction_expansion_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_expansion_elf(tmp_path)
    original_image = binary_path.read_bytes()
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 0.0, "seed": 20260923}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 expanded ELF ARM64 code: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF ARM64 expansion records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF ARM64 image")
    executed = _run_arm64(binary_path)
    expect(
        (executed.returncode, executed.stdout, executed.stderr) == (42, "", ""),
        "probability=0 changed ELF ARM64 execution",
    )


def test_elf_arm64_instruction_expansion_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_expansion_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20260923}
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        real_write_bytes = binary.write_bytes
        target_addresses = {
            instruction["addr"]
            for function in binary.get_functions()
            for instruction in binary.get_function_disasm(function["addr"])
            if instruction.get("disasm", "").lower().startswith("lsl w1, w1")
        }
        expect(target_addresses, "ELF ARM64 expansion fixture has no expected LSL candidate")
        partial_failure = False

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if address in target_addresses and not partial_failure:
                expect(
                    len(data) == _AARCH64_INSTRUCTION_SIZE,
                    f"expected one AArch64 instruction write, got {len(data)} bytes",
                )
                partial_failure = True
                expect(
                    real_write_bytes(address, data[: _AARCH64_INSTRUCTION_SIZE // 2]),
                    "could not inject partial ELF ARM64 expansion write",
                )
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = _run_arm64(binary_path)
    expect(partial_failure, "ELF ARM64 expansion did not exercise partial-write handling")
    expect(result["mutations_applied"] == 0, f"partial ELF ARM64 expansion was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial ELF ARM64 expansion retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial ELF ARM64 expansion changed the full image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial ELF ARM64 expansion changed native execution",
    )


def test_elf_arm64_instruction_expansion_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_arm64_execution()

    original_path = _build_arm64_expansion_elf(tmp_path)
    original_image = original_path.read_bytes()
    original = _run_arm64(original_path)
    session = MorphSession(tmp_path / "elf-arm64-expansion-validation-rejection")
    working_path = session.start(original_path)
    validation_calls: list[object] = []
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20260923}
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

    rejected = _run_arm64(working_path)
    expect(result["mutations_applied"] == 0, f"rejected ELF ARM64 expansion was counted: {result!r}")
    expect(validation_calls, "ELF ARM64 expansion did not reach mutation validation")
    expect(not mutation_pass.get_records(), "validation rejection retained ELF ARM64 expansion records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full ELF ARM64 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (rejected.returncode, rejected.stdout, rejected.stderr)
        == (42, "", ""),
        "validation rejection changed native ELF ARM64 execution",
    )
    expect(session.cleanup(), "ELF ARM64 expansion validation session cleanup failed")


def test_elf_arm64_instruction_expansion_mov_xzr_to_eor_preserves_native_exit_code(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_expansion_elf(tmp_path, zero_register_fixture=True)
    original = _run_arm64(binary_path)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20261221}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    mutated = _run_arm64(binary_path)
    expect(result["mutations_applied"] == 1 and len(records) == 1, f"AArch64 MOV/XZR did not expand: {result!r}")
    expect(
        records[0].original_disasm == "mov x2, xzr" and records[0].mutated_disasm == "eor x2, x2, x2",
        f"unexpected AArch64 zero-register expansion: {records[0].to_dict()!r}",
    )
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "AArch64 MOV x2,XZR → EOR x2,x2,x2 changed native result",
    )


def test_elf_arm64_instruction_expansion_mov_xzr_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_expansion_elf(tmp_path, zero_register_fixture=True)
    original_image = binary_path.read_bytes()
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 0.0, "seed": 20261221}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero AArch64 MOV/XZR changed the full image")
    executed = _run_arm64(binary_path)
    expect((executed.returncode, executed.stdout, executed.stderr) == (42, "", ""))


def test_elf_arm64_instruction_expansion_mov_xzr_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_expansion_elf(tmp_path, zero_register_fixture=True)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20261221}
    )
    partial_failure = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        target_addresses = {
            int(instruction["addr"])
            for function in binary.get_functions()
            for instruction in binary.get_function_disasm(function["addr"])
            if instruction.get("disasm", "").lower() == "mov x2, xzr"
        }
        expect(target_addresses, "AArch64 MOV/XZR fixture has no exact expansion candidate")
        real_write = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if address in target_addresses and not partial_failure:
                expect(
                    len(data) == _AARCH64_INSTRUCTION_SIZE, f"expected one AArch64 instruction, got {len(data)} bytes"
                )
                partial_failure = True
                expect(real_write(address, data[:2]), "could not inject partial AArch64 MOV/XZR write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = _run_arm64(binary_path)
    expect(partial_failure, "AArch64 MOV/XZR did not reach partial-write handling")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial AArch64 MOV/XZR rollback changed the full image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial AArch64 MOV/XZR rollback changed native execution",
    )


def test_elf_arm64_instruction_expansion_mov_xzr_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_arm64_execution()

    original_path = _build_arm64_expansion_elf(tmp_path, zero_register_fixture=True)
    original_image = original_path.read_bytes()
    original = _run_arm64(original_path)
    session = MorphSession(tmp_path / "elf-arm64-mov-xzr-expansion-validation-rejection")
    working_path = session.start(original_path)
    validation_calls: list[object] = []
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 20261221}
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

    rejected = _run_arm64(working_path)
    expect(result["mutations_applied"] == 0 and validation_calls, f"AArch64 MOV/XZR was not rejected: {result!r}")
    expect(not mutation_pass.get_records(), "AArch64 MOV/XZR validator rejection retained records")
    expect(working_path.read_bytes() == original_image, "validator rejection changed the AArch64 MOV/XZR image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (rejected.returncode, rejected.stdout, rejected.stderr)
        == (42, "", ""),
        "AArch64 MOV/XZR validator rejection changed native execution",
    )
    expect(session.cleanup(), "AArch64 MOV/XZR validation session cleanup failed")


def test_elf_arm64_instruction_expansion_mov_zero_to_eor_preserves_native_exit_code(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_expansion_elf(tmp_path, zero_immediate_fixture=True)
    original = _run_arm64(binary_path)
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    mutated = _run_arm64(binary_path)
    expect(result["mutations_applied"] == 1 and len(records) == 1, f"AArch64 MOV-zero did not expand: {result!r}")
    expect(
        records[0].original_disasm == "mov x2, 0" and records[0].mutated_disasm == "eor x2, x2, x2",
        f"unexpected AArch64 MOV-zero expansion: {records[0].to_dict()!r}",
    )
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "AArch64 MOV x2,0 → EOR x2,x2,x2 changed native result",
    )


def test_elf_arm64_instruction_expansion_mov_zero_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_expansion_elf(tmp_path, zero_immediate_fixture=True)
    original_image = binary_path.read_bytes()
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 0.0, "seed": 1})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero AArch64 MOV-zero changed the full image")
    executed = _run_arm64(binary_path)
    expect((executed.returncode, executed.stdout, executed.stderr) == (42, "", ""))


def test_elf_arm64_instruction_expansion_mov_zero_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_expansion_elf(tmp_path, zero_immediate_fixture=True)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1})
    partial_failure = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        target_addresses = {
            int(instruction["addr"])
            for function in binary.get_functions()
            for instruction in binary.get_function_disasm(function["addr"])
            if instruction.get("disasm", "").lower() == "mov x2, 0"
        }
        expect(target_addresses, "AArch64 MOV-zero fixture has no exact expansion candidate")
        real_write = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if address in target_addresses and not partial_failure:
                expect(
                    len(data) == _AARCH64_INSTRUCTION_SIZE, f"expected one AArch64 instruction, got {len(data)} bytes"
                )
                partial_failure = True
                expect(real_write(address, data[:2]), "could not inject partial AArch64 MOV-zero write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = _run_arm64(binary_path)
    expect(partial_failure, "AArch64 MOV-zero did not reach partial-write handling")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial AArch64 MOV-zero rollback changed the full image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial AArch64 MOV-zero rollback changed native execution",
    )


def test_elf_arm64_instruction_expansion_mov_zero_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_arm64_execution()

    original_path = _build_arm64_expansion_elf(tmp_path, zero_immediate_fixture=True)
    original_image = original_path.read_bytes()
    original = _run_arm64(original_path)
    session = MorphSession(tmp_path / "elf-arm64-mov-zero-expansion-validation-rejection")
    working_path = session.start(original_path)
    validation_calls: list[object] = []
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1})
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

    rejected = _run_arm64(working_path)
    expect(result["mutations_applied"] == 0 and validation_calls, f"AArch64 MOV-zero was not rejected: {result!r}")
    expect(not mutation_pass.get_records(), "AArch64 MOV-zero validator rejection retained records")
    expect(working_path.read_bytes() == original_image, "validator rejection changed the AArch64 MOV-zero image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (rejected.returncode, rejected.stdout, rejected.stderr)
        == (42, "", ""),
        "AArch64 MOV-zero validator rejection changed native execution",
    )
    expect(session.cleanup(), "AArch64 MOV-zero validation session cleanup failed")


def _force_arm64_mov_zero_expansion_to_sub(monkeypatch: pytest.MonkeyPatch) -> None:
    replacement = [("sub", "reg", "reg", "reg")]
    monkeypatch.setattr(
        "r2morph.mutations.instruction_expansion.random.choice",
        lambda expansions: replacement if replacement in expansions else expansions[0],
    )


def test_elf_arm64_instruction_expansion_mov_zero_to_sub_preserves_nzcv_and_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm64_execution()
    _force_arm64_mov_zero_expansion_to_sub(monkeypatch)

    binary_path = _build_arm64_expansion_elf(tmp_path, zero_immediate_fixture=True)
    original = _run_arm64(binary_path)
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    mutated = _run_arm64(binary_path)
    expect(result["mutations_applied"] == 1 and len(records) == 1, f"AArch64 MOV-zero did not expand: {result!r}")
    expect(
        records[0].original_disasm == "mov x2, 0" and records[0].mutated_disasm == "sub x2, x2, x2",
        f"unexpected AArch64 MOV-zero/SUB rewrite: {records[0].to_dict()!r}",
    )
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "AArch64 MOV x2,0 → SUB x2,x2,x2 changed result or live NZCV",
    )


def test_elf_arm64_instruction_expansion_mov_zero_to_sub_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_expansion_elf(tmp_path, zero_immediate_fixture=True)
    original_image = binary_path.read_bytes()
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 0.0, "seed": 1})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero AArch64 MOV-zero/SUB changed the full image")
    executed = _run_arm64(binary_path)
    expect((executed.returncode, executed.stdout, executed.stderr) == (42, "", ""))


def test_elf_arm64_instruction_expansion_mov_zero_to_sub_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm64_execution()
    _force_arm64_mov_zero_expansion_to_sub(monkeypatch)

    binary_path = _build_arm64_expansion_elf(tmp_path, zero_immediate_fixture=True)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1})
    partial_failure = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        target_addresses = {
            int(instruction["addr"])
            for function in binary.get_functions()
            for instruction in binary.get_function_disasm(function["addr"])
            if instruction.get("disasm", "").lower() == "mov x2, 0"
        }
        expect(target_addresses, "AArch64 MOV-zero/SUB fixture has no exact expansion candidate")
        real_write = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if address in target_addresses and not partial_failure:
                expect(
                    len(data) == _AARCH64_INSTRUCTION_SIZE, f"expected one AArch64 instruction, got {len(data)} bytes"
                )
                partial_failure = True
                expect(real_write(address, data[:2]), "could not inject partial AArch64 MOV-zero/SUB write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = _run_arm64(binary_path)
    expect(partial_failure, "AArch64 MOV-zero/SUB did not reach partial-write handling")
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial AArch64 MOV-zero/SUB rollback changed the full image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial AArch64 MOV-zero/SUB rollback changed native execution or NZCV",
    )


def test_elf_arm64_instruction_expansion_mov_zero_to_sub_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm64_execution()
    _force_arm64_mov_zero_expansion_to_sub(monkeypatch)

    original_path = _build_arm64_expansion_elf(tmp_path, zero_immediate_fixture=True)
    original_image = original_path.read_bytes()
    original = _run_arm64(original_path)
    session = MorphSession(tmp_path / "elf-arm64-mov-zero-sub-expansion-validation-rejection")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, object]] = []
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1})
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

    rejected = _run_arm64(working_path)
    expect(result["mutations_applied"] == 0 and len(validation_calls) == 1, result)
    expect(validation_calls[0]["mutated_disasm"] == "sub x2, x2, x2", validation_calls[0])
    expect(not mutation_pass.get_records(), "AArch64 MOV-zero/SUB validation rejection retained records")
    expect(working_path.read_bytes() == original_image, "AArch64 MOV-zero/SUB validation rejection changed the image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (rejected.returncode, rejected.stdout, rejected.stderr)
        == (42, "", ""),
        "AArch64 MOV-zero/SUB validation rejection changed execution or NZCV",
    )
    expect(session.cleanup(), "AArch64 MOV-zero/SUB expansion validation session cleanup failed")


def _force_arm64_lsl_x2_expansion_to_add(monkeypatch: pytest.MonkeyPatch) -> None:
    replacement = [("add", "reg", "reg", "reg")]
    monkeypatch.setattr(
        "r2morph.mutations.instruction_expansion.random.choice",
        lambda expansions: replacement if replacement in expansions else expansions[0],
    )


def _isolate_arm64_lsl_x2_candidate(
    mutation_pass: InstructionExpansionPass,
    monkeypatch: pytest.MonkeyPatch,
    target_address: int,
) -> None:
    choose_expansion = mutation_pass._choose_expansion

    def choose_only_lsl_x2(
        instruction: dict[str, object],
        arch_family: str,
        function_size: int,
        *,
        flags_live_after: bool = True,
    ) -> list[tuple[str, ...]] | None:
        if (
            instruction.get("disasm", "").lower() != "lsl x2, x2, 1"
            or int(instruction.get("addr", 0)) != target_address
        ):
            return None
        return choose_expansion(
            instruction,
            arch_family,
            function_size,
            flags_live_after=flags_live_after,
        )

    monkeypatch.setattr(mutation_pass, "_choose_expansion", choose_only_lsl_x2)


def test_elf_arm64_instruction_expansion_lsl_x2_to_add_preserves_boundary_results_and_nzcv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm64_execution()
    _force_arm64_lsl_x2_expansion_to_add(monkeypatch)
    binary_path = _build_arm64_expansion_elf(tmp_path, arithmetic_fixture="lsl_x2")
    original = _run_arm64(binary_path)
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 3, "probability": 1.0, "seed": 1})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        candidates = [
            instruction
            for function in binary.get_functions()
            for instruction in binary.get_function_disasm(function["addr"])
            if instruction.get("disasm", "").lower() == "lsl x2, x2, 1"
        ]
        expect(len(candidates) == len(range(3)), f"unexpected boundary fixture candidates: {candidates!r}")
        candidate_addresses = [int(candidate["addr"]) for candidate in candidates]
        original_encodings = [binary.read_bytes(address, _AARCH64_INSTRUCTION_SIZE) for address in candidate_addresses]
        expect(
            original_encodings == [bytes.fromhex("42f87fd3")] * len(candidates),
            f"unexpected LSL encodings: {[encoding.hex() for encoding in original_encodings]!r}",
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        mutated_encodings = [binary.read_bytes(address, _AARCH64_INSTRUCTION_SIZE) for address in candidate_addresses]
    mutated = _run_arm64(binary_path)
    expect(result["mutations_applied"] == len(candidates) and len(records) == len(candidates), result)
    expect(
        all(
            record.original_disasm == "lsl x2, x2, 1" and record.mutated_disasm == "add x2, x2, x2"
            for record in records
        ),
        [record.to_dict() for record in records],
    )
    expect(
        mutated_encodings == [bytes.fromhex("4200028b")] * len(candidates),
        f"unexpected ADD encodings: {[encoding.hex() for encoding in mutated_encodings]!r}",
    )
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        "LSL/ADD boundary behavior or NZCV differed",
    )


def test_elf_arm64_instruction_expansion_lsl_x2_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_arm64_execution()
    binary_path = _build_arm64_expansion_elf(tmp_path, arithmetic_fixture="lsl_x2")
    original_image = binary_path.read_bytes()
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 0.0, "seed": 1})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "probability-zero LSL/ADD changed the full ELF image")


def test_elf_arm64_instruction_expansion_lsl_x2_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm64_execution()
    _force_arm64_lsl_x2_expansion_to_add(monkeypatch)
    binary_path = _build_arm64_expansion_elf(tmp_path, arithmetic_fixture="lsl_x2")
    original_image = binary_path.read_bytes()
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1})
    failed = False
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        candidates = [
            int(i["addr"])
            for f in binary.get_functions()
            for i in binary.get_function_disasm(f["addr"])
            if i.get("disasm", "").lower() == "lsl x2, x2, 1"
        ]
        expect(
            len(candidates) == _LSL_X2_BOUNDARY_CASE_COUNT,
            f"expected {_LSL_X2_BOUNDARY_CASE_COUNT} exact LSL candidates, found {candidates!r}",
        )
        target_address = candidates[0]
        _isolate_arm64_lsl_x2_candidate(mutation_pass, monkeypatch, target_address)
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal failed
            if address == target_address and not failed:
                failed = True
                expect(real_write(address, data[:2]), "failed injecting partial LSL write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(failed and result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "partial LSL write rollback changed the full ELF image")


def test_elf_arm64_instruction_expansion_lsl_x2_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_arm64_execution()
    _force_arm64_lsl_x2_expansion_to_add(monkeypatch)
    original_path = _build_arm64_expansion_elf(tmp_path, arithmetic_fixture="lsl_x2")
    original_image = original_path.read_bytes()
    session = MorphSession(tmp_path / "elf-arm64-lsl-add-validation-rejection")
    working_path = session.start(original_path)
    calls: list[dict[str, object]] = []
    mutation_pass = InstructionExpansionPass(config={"max_expansions_per_function": 1, "probability": 1.0, "seed": 1})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(working_path, writable=True) as binary:
        binary.analyze()
        candidate_addresses = [
            int(instruction["addr"])
            for function in binary.get_functions()
            for instruction in binary.get_function_disasm(function["addr"])
            if instruction.get("disasm", "").lower() == "lsl x2, x2, 1"
        ]
        expect(
            len(candidate_addresses) == _LSL_X2_BOUNDARY_CASE_COUNT,
            f"working copy has {len(candidate_addresses)} exact LSL candidates, expected "
            f"{_LSL_X2_BOUNDARY_CASE_COUNT}: {candidate_addresses!r}",
        )
        expect(
            working_path.read_bytes() == original_image,
            "working copy differs from original image before validator-rejection apply",
        )
        target_address = candidate_addresses[0]
        target_bytes = binary.read_bytes(target_address, _AARCH64_INSTRUCTION_SIZE)
        expect(
            target_bytes == bytes.fromhex("42f87fd3"),
            f"working-copy candidate at 0x{target_address:x} has unexpected bytes: {target_bytes.hex()}",
        )
        _isolate_arm64_lsl_x2_candidate(mutation_pass, monkeypatch, target_address)
        checkpoint_count_before = len(session.checkpoints)
        result = mutation_pass.apply(binary)
        binary.save()
    expect(
        len(session.checkpoints) == checkpoint_count_before + 1,
        "isolated LSL candidate did not create a mutation checkpoint: "
        f"candidates={candidate_addresses!r}, result={result!r}",
    )
    expect(
        result["mutations_applied"] == 0 and len(calls) == 1,
        "isolated LSL validator was not reached exactly once: "
        f"candidates={candidate_addresses!r}, calls={calls!r}, result={result!r}",
    )
    expect(calls[0]["original_disasm"] == "lsl x2, x2, 1" and calls[0]["mutated_disasm"] == "add x2, x2, x2", calls[0])
    expect(
        not mutation_pass.get_records() and working_path.read_bytes() == original_image,
        "validation rejection did not restore the full LSL/ADD image",
    )
    expect(session.cleanup(), "AArch64 LSL/ADD expansion validation session cleanup failed")


def test_elf_arm64_instruction_expansion_unsupported_add_sub_one_aliases_are_full_image_noop(
    tmp_path: Path,
) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_expansion_elf(tmp_path, arithmetic_fixture=True)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)
    mutation_pass = InstructionExpansionPass(
        config={"max_expansions_per_function": 2, "probability": 1.0, "seed": 20261222}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        candidates = {
            instruction.get("disasm", "").lower()
            for function in binary.get_functions()
            for instruction in binary.get_function_disasm(function["addr"])
            if instruction.get("disasm", "").lower() in {"add x2, x2, 1", "sub x2, x2, 1"}
        }
        expect(candidates == {"add x2, x2, 1", "sub x2, x2, 1"}, f"unexpected AArch64 fixture: {candidates!r}")
        result = mutation_pass.apply(binary)
        binary.save()

    unchanged = _run_arm64(binary_path)
    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records(), result)
    expect(binary_path.read_bytes() == original_image, "unsupported AArch64 ADD/SUB-one aliases changed the image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (unchanged.returncode, unchanged.stdout, unchanged.stderr)
        == (42, "", ""),
        "unsupported AArch64 ADD/SUB-one aliases changed native execution",
    )


def _build_arm64_dead_code_elf(tmp_path: Path) -> Path:
    if platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}:
        compiler = shutil.which("aarch64-linux-gnu-gcc")
    else:
        compiler = shutil.which("cc") or shutil.which("clang")
    if compiler is None:
        raise RuntimeError("an AArch64 compiler is required for the ELF dead-code fixture")
    source = tmp_path / "arm64_dead_code.S"
    source.write_text(
        ".text\n"
        ".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "    bl compute\n"
        "    mov w8, #93\n"
        "    svc #0\n"
        ".type compute,%function\n"
        "compute:\n"
        "    mov w1, #41\n" + "    nop\n" * 12 + "    add w0, w1, #1\n"
        "    ret\n"
        ".size compute, .-compute\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "arm64_dead_code"
    run_command(
        [compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
        check=True,
        text=True,
    )
    return binary_path


def test_elf_arm64_dead_code_injection_preserves_native_exit_code(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_dead_code_elf(tmp_path)
    original = _run_arm64(binary_path)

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

    mutated = _run_arm64(binary_path)
    expect(
        result["mutations_applied"] > 0
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (42, "", ""),
        f"ELF ARM64 dead-code injection changed execution: {result=}, {original=}, {mutated=}",
    )


def test_elf_arm64_dead_code_injection_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_dead_code_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)
    mutation_pass = DeadCodeInjectionPass(
        {
            "max_injections_per_function": 1,
            "probability": 0.0,
            "min_padding_size": 16,
            "code_complexity": "medium",
            "seed": 1338,
        }
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    unchanged = _run_arm64(binary_path)
    expect(result["mutations_applied"] == 0, f"probability=0 changed ELF ARM64 DeadCodeInjection: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF ARM64 DeadCodeInjection records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete ELF ARM64 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (unchanged.returncode, unchanged.stdout, unchanged.stderr)
        == (42, "", ""),
        "probability=0 changed ELF ARM64 DeadCodeInjection execution",
    )


def test_elf_arm64_dead_code_injection_partial_write_restores_full_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_arm64_execution()

    binary_path = _build_arm64_dead_code_elf(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_arm64(binary_path)
    mutation_pass = DeadCodeInjectionPass(
        {
            "max_injections_per_function": 1,
            "probability": 1.0,
            "min_padding_size": 16,
            "code_complexity": "medium",
            "seed": 1338,
        }
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze()
        compute = next(function for function in binary.get_functions() if function.get("name", "").endswith("compute"))
        nop_addresses = {
            instruction["addr"]
            for instruction in binary.get_function_disasm(compute["addr"])
            if instruction.get("disasm", "").lower() == "nop"
        }
        expect(nop_addresses, "ELF ARM64 dead-code fixture contains no NOP padding")
        real_write_bytes = binary.write_bytes
        partial_failure = False

        def partial_write_once(address: int, data: bytes) -> bool:
            nonlocal partial_failure
            if address in nop_addresses and not partial_failure:
                expect(len(data) > 1, "ELF ARM64 dead-code injection did not issue a multi-byte write")
                partial_failure = True
                expect(real_write_bytes(address, data[:1]), "could not inject partial ELF ARM64 dead-code write")
                return False
            return real_write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        result = mutation_pass.apply(binary)
        binary.save()

    restored = _run_arm64(binary_path)
    expect(partial_failure, "ELF ARM64 dead-code injection did not exercise partial-write handling")
    expect(result["mutations_applied"] == 0, f"partial ELF ARM64 DeadCodeInjection was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial ELF ARM64 DeadCodeInjection retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial ELF ARM64 DeadCodeInjection changed the full image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (restored.returncode, restored.stdout, restored.stderr)
        == (42, "", ""),
        "partial ELF ARM64 DeadCodeInjection changed native execution",
    )


def test_elf_arm64_dead_code_injection_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    _require_arm64_execution()

    original_path = _build_arm64_dead_code_elf(tmp_path)
    original_image = original_path.read_bytes()
    original = _run_arm64(original_path)
    session = MorphSession(tmp_path / "elf-arm64-dead-code-validation-rejection")
    working_path = session.start(original_path)
    validation_calls: list[object] = []
    mutation_pass = DeadCodeInjectionPass(
        {
            "max_injections_per_function": 1,
            "probability": 1.0,
            "min_padding_size": 16,
            "code_complexity": "medium",
            "seed": 1338,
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
        binary.analyze()
        result = mutation_pass.apply(binary)
        binary.save()

    rejected = _run_arm64(working_path)
    expect(result["mutations_applied"] == 0, f"rejected ELF ARM64 DeadCodeInjection was counted: {result!r}")
    expect(validation_calls, "ELF ARM64 DeadCodeInjection did not reach mutation validation")
    expect(not mutation_pass.get_records(), "validation rejection retained ELF ARM64 DeadCodeInjection records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the full ELF ARM64 image")
    expect(
        (original.returncode, original.stdout, original.stderr)
        == (rejected.returncode, rejected.stdout, rejected.stderr)
        == (42, "", ""),
        "validation rejection changed native ELF ARM64 DeadCodeInjection execution",
    )
    expect(session.cleanup(), "ELF ARM64 DeadCodeInjection validation session cleanup failed")
