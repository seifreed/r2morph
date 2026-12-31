import json
import logging
import platform
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.adapters.process import ProcessTimeoutError
from r2morph.core.binary import Binary
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from r2morph.mutations.api_hashing import HASH_ALGORITHMS, APIHashingPass
from r2morph.mutations.code_mobility import CodeMobilityPass
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.mutations.dead_code_injection import DeadCodeInjectionPass
from r2morph.mutations.function_outlining import FunctionOutliningPass
from r2morph.mutations.import_obfuscation import ImportTableObfuscationPass
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.mutations.instruction_substitution import InstructionSubstitutionPass
from r2morph.mutations.nop_insertion import NopInsertionPass
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from r2morph.mutations.pattern_substitution import PatternSubstitutionPass
from r2morph.mutations.polymorphic_engine import PolymorphicEnginePass
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from r2morph.mutations.stack_strings import StackStringsPass, _find_string_reference
from r2morph.mutations.string_obfuscation import StringObfuscationPass
from r2morph.platform.pe_handler import PEHandler
from r2morph.relocations.cave_injector import CodeCaveInjector
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.process import run_command

_PE_X86_SAFE_NOP_COUNT = 3
_PE_X86_SAFE_NOP_BYTES = {"89c0", "87c9", "8d12"}
_X86_CALL_INSTRUCTION_SIZE = 5
_X86_CALL_OPCODE = bytes((0xE8,))
_CODE_MOBILITY_CAVE_WRITE_INDEX = 1
_CODE_MOBILITY_ENTRY_WRITE_INDEX = 2
_PE_ARMNT_NOP_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm32_nop_insertion.exe"


def _copy_pe_armnt_nop_fixture(tmp_path: Path) -> Path:
    target = tmp_path / _PE_ARMNT_NOP_FIXTURE.name
    shutil.copyfile(_PE_ARMNT_NOP_FIXTURE, target)
    return target


def _pe_toolchain() -> tuple[str, str | None]:
    """Resolve a PE compiler and either native Windows or Wine execution."""
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("x86_64-w64-mingw32-gcc")
    if compiler is None and is_windows:
        compiler = shutil.which("gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a PE compiler and a native Windows or Wine runtime are required")
    return compiler, runtime


def _pe_x86_toolchain() -> tuple[str, str | None]:
    """Resolve a 32-bit PE compiler and either native Windows or Wine execution."""
    is_windows = platform.system() == "Windows"
    compiler = shutil.which("i686-w64-mingw32-gcc")
    runtime = None if is_windows else shutil.which("wine")
    if compiler is None or (not is_windows and runtime is None):
        pytest.skip("a 32-bit PE compiler and a native Windows or Wine runtime are required")
    return compiler, runtime


def _run_pe(binary_path: Path, runtime: str | None) -> subprocess.CompletedProcess[Any]:
    command = [str(binary_path)] if runtime is None else [runtime, str(binary_path)]
    return run_command(command, timeout=30)


def _pe_execution_observables(
    execution: subprocess.CompletedProcess[Any], runtime: str | None
) -> tuple[int, bytes] | tuple[int, bytes, bytes]:
    observables = (execution.returncode, execution.stdout)
    # Wine emits host-side startup diagnostics on stderr; native Windows CI
    # checks stderr as part of the execution contract.
    return observables if runtime is not None else (*observables, execution.stderr)


def _assert_api_hashing_callsite_records(
    api_hashing: APIHashingPass, *, require_indirect_iat_call: bool = True
) -> None:
    indirect_call_found = False
    for record in api_hashing.get_records():
        for site in record.metadata["patched_call_sites"]:
            address = int(site["address"], 16)
            original = bytes.fromhex(site["original_bytes"])
            patched = bytes.fromhex(site["patched_bytes"])
            indirect_call = original.startswith(b"\xff\x15")
            indirect_call_found |= indirect_call
            instruction_size = 6 if indirect_call else 5
            opcode_size = 2 if indirect_call else 1

            expect(len(patched) == instruction_size)
            expect(patched[:opcode_size] == (b"\x2e\xe8" if indirect_call else b"\xe8"))
            displacement = int.from_bytes(patched[opcode_size:], "little", signed=True)
            expect(address + instruction_size + displacement == record.start_address)

    if platform.system() == "Windows" and require_indirect_iat_call:
        expect(indirect_call_found, "Windows PE fixture did not exercise an indirect IAT call")


def test_api_hashing_pe_x86_64_preserves_native_execution(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    api_names = ("malloc", "free")
    source = tmp_path / "api_hashing.c"
    source.write_text(
        "#include <stddef.h>\n"
        "__declspec(dllimport) void *malloc(size_t);\n"
        "__declspec(dllimport) void free(void *);\n"
        '__asm__(".section .text$zz\\n.Lapi_hashing_cave:\\n'
        ' jmp 1f\\n.rept 4096\\n nop\\n.endr\\n1: ret\\n");\n'
        "static void *direct_malloc(size_t n) { void *p; "
        '__asm__ volatile("subq $32, %%rsp\\n\\tcall *__imp_malloc(%%rip)\\n\\taddq $32, %%rsp" '
        ': "=a"(p) : "c"(n) : "memory"); return p; }\n'
        "static void direct_free(void *p) { "
        '__asm__ volatile("subq $32, %%rsp\\n\\tcall *__imp_free(%%rip)\\n\\taddq $32, %%rsp" '
        ': : "c"(p) : "rax", "memory"); }\n'
        "int main(void) { void *p = direct_malloc(16); int failed = p == 0; "
        "direct_free(p); return failed ? 1 : 42; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "api_hashing.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(
        (original.returncode, original.stdout) == (42, b""),
        "PE x86-64 API hashing fixture failed before mutation: "
        f"rc={original.returncode}, stdout={original.stdout!r}, stderr={original.stderr!r}",
    )

    api_hashing = APIHashingPass(config={"api_list": list(api_names)})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = api_hashing.apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum(), "failed to repair the PE checksum after API hashing")
    expect(handler.validate_integrity()[0], "PE integrity validation failed after API hashing")
    mutated = _run_pe(binary_path, runtime)

    expect(
        result["imports_hashed"] == len(api_names),
        f"PE API hashing did not patch malloc and free: {result!r}",
    )
    _assert_api_hashing_callsite_records(api_hashing)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        "PE x86-64 API hashing changed native execution: "
        f"original=(rc={original.returncode}, stdout={original.stdout!r}, stderr={original.stderr!r}); "
        f"mutated=(rc={mutated.returncode}, stdout={mutated.stdout!r}, stderr={mutated.stderr!r})",
    )


@pytest.mark.parametrize("hash_algorithm", tuple(HASH_ALGORITHMS))
def test_api_hashing_pe_x86_64_resolves_kernel32_exports(tmp_path: Path, hash_algorithm: str) -> None:
    compiler, runtime = _pe_toolchain()
    source = tmp_path / "kernel32_api_hashing.c"
    source.write_text(
        "__declspec(dllimport) unsigned long GetCurrentProcessId(void);\n"
        '__asm__(".section .text$zz\\n.Lapi_hashing_cave:\\n'
        ' jmp 1f\\n.rept 4096\\n nop\\n.endr\\n1: ret\\n");\n'
        "static unsigned long direct_getpid(void) { unsigned long result; "
        '__asm__ volatile("subq $40, %%rsp\\n\\tcall *__imp_GetCurrentProcessId(%%rip)\\n\\taddq $40, %%rsp" '
        ': "=a"(result) : : "rcx", "rdx", "r8", "r9", "memory"); return result; }\n'
        "int main(void) { return direct_getpid() == 0 ? 1 : 42; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "kernel32_api_hashing.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(
        (original.returncode, original.stdout) == (42, b""),
        "PE x86-64 Kernel32 fixture failed before mutation: "
        f"rc={original.returncode}, stdout={original.stdout!r}, stderr={original.stderr!r}",
    )

    api_hashing = APIHashingPass(config={"api_list": ["GetCurrentProcessId"], "hash_algorithm": hash_algorithm})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = api_hashing.apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum(), "failed to repair the PE checksum after Kernel32 API hashing")
    expect(handler.validate_integrity()[0], "PE integrity validation failed after Kernel32 API hashing")
    mutated = _run_pe(binary_path, runtime)
    expect(
        result["imports_hashed"] == 1,
        f"PE Kernel32 API hashing did not patch GetCurrentProcessId: {result!r}",
    )
    _assert_api_hashing_callsite_records(api_hashing)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        f"PE x86-64 Kernel32 API hashing failed with {hash_algorithm}: "
        f"original=(rc={original.returncode}, stdout={original.stdout!r}, stderr={original.stderr!r}); "
        f"mutated=(rc={mutated.returncode}, stdout={mutated.stdout!r}, stderr={mutated.stderr!r})",
    )


def test_api_hashing_pe_x86_preserves_native_execution(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    api_names = ("malloc", "free")
    source = tmp_path / "api_hashing_x86.c"
    source.write_text(
        "#include <stdlib.h>\n"
        '__asm__(".section .text$zz\\n.Lapi_hashing_cave:\\n'
        ' jmp 1f\\n.rept 4096\\n nop\\n.endr\\n1: ret\\n");\n'
        "int main(void) { void *p = malloc(16); int failed = p == 0; free(p); return failed ? 1 : 42; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "api_hashing_x86.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)

    api_hashing = APIHashingPass(config={"api_list": list(api_names), "arch": "x86"})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = api_hashing.apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum(), "failed to repair the PE checksum after API hashing")
    expect(handler.validate_integrity()[0], "PE integrity validation failed after API hashing")
    mutated = _run_pe(binary_path, runtime)

    expect(
        result["imports_hashed"] == len(api_names),
        f"PE x86 API hashing did not patch malloc and free: {result!r}",
    )
    _assert_api_hashing_callsite_records(api_hashing, require_indirect_iat_call=False)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout) == (42, b""),
        "PE x86 API hashing changed native execution",
    )


def _assert_pe_info_command_completes(binary_path: Path) -> None:
    radare2 = shutil.which("radare2")
    if radare2 is None:
        raise AssertionError("radare2 executable is required for PE smoke")
    result = run_command([radare2, "-q0", "-2", "-w", "-c", "ij", str(binary_path)], timeout=30)
    expect(
        result.returncode == 0 and b'"bintype":"pe"' in result.stdout,
        f"standalone radare2 PE info query failed: {result.returncode}, {result.stdout[:256]!r}",
    )


def _assert_r2pipe_pe_commands_complete(binary_path: Path) -> None:
    if platform.system() != "Windows":
        return

    probe = (
        "import faulthandler, json, os, sys\n"
        "trace = open(sys.argv[2], 'w')\n"
        "trace.write(f\"parent_term={os.environ.get('TERM', '<unset>')}\\n\")\n"
        "trace.write('stage=r2pipe.open\\n'); trace.flush()\n"
        "faulthandler.dump_traceback_later(5, file=trace)\n"
        "from r2morph.adapters.r2pipe_adapter import open_r2pipe\n"
        "r2 = open_r2pipe(sys.argv[1], flags=sys.argv[3:])\n"
        "trace.write('stage=version-command\\n'); trace.flush(); r2.cmd('?V')\n"
        "trace.write('stage=ij-command\\n'); trace.flush()\n"
        "print(json.dumps(r2.cmdj('ij')), flush=True)\n"
        "faulthandler.cancel_dump_traceback_later(); r2.quit(); trace.close()\n"
    )
    trace_path = binary_path.with_name(f"{binary_path.stem}-r2pipe.trace")
    try:
        result = run_command(
            [sys.executable, "-c", probe, str(binary_path), str(trace_path), "-2"],
            timeout=15,
        )
    except ProcessTimeoutError:
        trace = trace_path.read_text(encoding="utf-8") if trace_path.exists() else "no Python trace"
        expect(False, f"bounded Windows r2pipe PE command timed out: {trace}")
    else:
        try:
            info = json.loads(result.stdout)
        except (json.JSONDecodeError, UnicodeDecodeError):
            info = {}
        binary_info = info.get("bin", {}) if isinstance(info, dict) else {}
        has_pe_info = isinstance(binary_info, dict) and binary_info.get("bintype") == "pe"
        response_shape = (
            f"type={type(info).__name__}, keys={sorted(info) if isinstance(info, dict) else None}, "
            f"bin_type={binary_info.get('bintype') if isinstance(binary_info, dict) else None}"
        )
        expect(
            result.returncode == 0 and has_pe_info,
            f"bounded Windows r2pipe PE command failed: {result.returncode}, {response_shape}, "
            f"stdout={result.stdout[:256]!r}, stderr={result.stderr[:256]!r}",
        )


def _build_pe_x86_64_nop_fixture(tmp_path: Path, compiler: str, optimization: str) -> Path:
    source = tmp_path / "nop_sample.c"
    source.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  volatile uint32_t cell = (uint32_t)value;\n"
        "  if ((cell & 1U) != 0U) {\n"
        "    cell = cell * 3U + 2U;\n"
        "  } else {\n"
        "    cell = cell / 2U;\n"
        "  }\n"
        '  __asm__ volatile("mov %%eax, %%eax\\n" : "+a"(value));\n'
        '  __asm__ volatile("mov %%r10, %%r10\\n" ::: "r10");\n'
        "  uint64_t preserved;\n"
        '  __asm__ volatile("movq %1, %%r10\\n\\t" "movq %%r10, %0" '
        ': "=r"(preserved) : "r"((uint64_t)value) : "r10");\n'
        "  return (int)(cell ^ (uint32_t)preserved);\n"
        "}\n"
        "int main(void) { return transform(41) != 84; }\n"
    )

    binary_path = tmp_path / "nop_sample.exe"
    run_command([compiler, f"-O{optimization}", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path


@pytest.mark.parametrize("optimization", ["0", "2"])
def test_nop_insertion_pe_x86_64_preserves_repaired_integrity(tmp_path: Path, optimization: str) -> None:
    compiler, runtime = _pe_toolchain()
    binary_path = _build_pe_x86_64_nop_fixture(tmp_path, compiler, optimization)
    original_execution = _run_pe(binary_path, runtime)
    expect(
        (
            _pe_execution_observables(original_execution, runtime) == (0, b"")
            if runtime is not None
            else _pe_execution_observables(original_execution, runtime) == (0, b"", b"")
        ),
        f"generated PE x86-64 fixture did not execute successfully: {original_execution!r}",
    )

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum())
    expect(handler.validate_integrity()[0])
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        target = next(function for function in binary.get_functions() if function.get("name") == "sym.transform")
        mutation_pass = NopInsertionPass(
            {
                "probability": 1.0,
                "max_nops_per_function": 2,
                "use_creative_nops": False,
                "seed": 1337,
            }
        )
        result = mutation_pass.apply(binary)
        records = [record for record in mutation_pass.get_records() if record.function_address == target["addr"]]
        binary.save()

    mutated_image = binary_path.read_bytes()
    changed_offsets = {
        offset
        for offset, (before, after) in enumerate(zip(original_image, mutated_image, strict=True))
        if before != after
    }
    expect(
        result["mutations_applied"] == len(records) == 1,
        f"PE x86-64 NOP insertion did not make exactly one transformation: {result!r}, {records!r}",
    )
    record = records[0]
    record_original = bytes.fromhex(record.original_bytes)
    record_mutated = bytes.fromhex(record.mutated_bytes)
    text_section = next(
        section
        for section in sections
        if int(section["vaddr"]) <= record.start_address
        and record.end_address < int(section["vaddr"]) + int(section["vsize"])
    )
    record_file_offset = int(text_section["paddr"]) + record.start_address - int(text_section["vaddr"])
    expect(
        record.original_disasm == "mov r10, r10"
        and record.mutated_disasm == "nop x3"
        and record_original == bytes.fromhex("4d89d2")
        and record_mutated == bytes.fromhex("909090")
        and original_image[record_file_offset : record_file_offset + len(record_original)] == record_original
        and mutated_image[record_file_offset : record_file_offset + len(record_mutated)] == record_mutated,
        f"PE x86-64 NOP record did not contain exact instruction bytes: {record!r}",
    )
    expect(
        changed_offsets == _pe_code_file_offsets(records, sections),
        f"PE x86-64 NOP changed bytes outside its mutation record: {changed_offsets=}, {records!r}",
    )

    expect(handler.fix_checksum())
    expect(handler.validate_integrity()[0])

    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        _pe_execution_observables(mutated_execution, runtime) == _pe_execution_observables(original_execution, runtime),
        f"PE x86-64 NOP insertion changed execution observables: {original_execution!r}, {mutated_execution!r}",
    )


@pytest.mark.parametrize("optimization", ["0", "2"])
def test_nop_insertion_pe_x86_64_probability_zero_is_a_noop(tmp_path: Path, optimization: str) -> None:
    compiler, runtime = _pe_toolchain()
    binary_path = _build_pe_x86_64_nop_fixture(tmp_path, compiler, optimization)
    original_execution = _run_pe(binary_path, runtime)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = NopInsertionPass(
            {"probability": 0.0, "max_nops_per_function": 2, "use_creative_nops": False, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"probability=0 applied PE x86-64 NOPs: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete PE x86-64 image")
    expect(
        _pe_execution_observables(mutated_execution, runtime) == _pe_execution_observables(original_execution, runtime),
        "probability=0 changed PE x86-64 execution observables",
    )


@pytest.mark.parametrize("optimization", ["0", "2"])
def test_nop_insertion_pe_x86_64_validation_rejection_rolls_back_full_image(tmp_path: Path, optimization: str) -> None:
    compiler, runtime = _pe_toolchain()
    original_path = _build_pe_x86_64_nop_fixture(tmp_path, compiler, optimization)
    original_image = original_path.read_bytes()
    original_execution = _run_pe(original_path, runtime)
    session = MorphSession(tmp_path / "pe-x86-64-nop-validation-rejection")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = NopInsertionPass(
        {"probability": 1.0, "max_nops_per_function": 2, "use_creative_nops": False, "seed": 1337}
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

    rejected_execution = _run_pe(working_path, runtime)
    expect(
        result["mutations_applied"] == 0
        and len(validation_calls) == 1
        and not mutation_pass.get_records()
        and working_path.read_bytes() == original_image,
        f"validation rejection did not restore full PE x86-64 image: {result!r}, {validation_calls!r}",
    )
    expect(
        _pe_execution_observables(rejected_execution, runtime)
        == _pe_execution_observables(original_execution, runtime),
        "validation rejection changed PE x86-64 execution observables",
    )
    expect(session.cleanup(), "PE x86-64 NOP rollback session cleanup failed")


@pytest.mark.parametrize("optimization", ["0", "2"])
@pytest.mark.parametrize("report_success", [False, True], ids=["write-false", "write-true"])
def test_nop_insertion_pe_x86_64_partial_instruction_write_restores_image(
    tmp_path: Path,
    optimization: str,
    report_success: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compiler, runtime = _pe_toolchain()
    binary_path = _build_pe_x86_64_nop_fixture(tmp_path, compiler, optimization)
    original_image = binary_path.read_bytes()
    original_execution = _run_pe(binary_path, runtime)
    attempted: set[int] = set()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        target = next(function for function in binary.get_functions() if function.get("name") == "sym.transform")
        candidate_addresses = {
            int(instruction["addr"])
            for instruction in binary.get_function_disasm(target["addr"])
            if instruction.get("bytes", "").lower() == "4d89d2"
        }
        expect(len(candidate_addresses) == 1, f"expected one pinned PE x86-64 NOP candidate: {candidate_addresses!r}")
        real_write_bytes = binary.write_bytes

        def partial_write(write_address: int, data: bytes) -> bool:
            if write_address in candidate_addresses and write_address not in attempted and data == b"\x90\x90\x90":
                attempted.add(write_address)
                expect(real_write_bytes(write_address, data[:1]))
                return report_success
            return real_write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 2, "use_creative_nops": False, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        attempted == candidate_addresses
        and result["mutations_applied"] == 0
        and not mutation_pass.get_records()
        and binary_path.read_bytes() == original_image,
        f"partial PE x86-64 NOP write was accepted or not restored: {result!r}, {attempted=}",
    )
    expect(
        _pe_execution_observables(mutated_execution, runtime) == _pe_execution_observables(original_execution, runtime),
        "partial PE x86-64 write failure changed execution observables",
    )


def test_short_jump_patching_pe_x86_64_preserves_flags(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    source = tmp_path / "short_jump_sample.c"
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
        "int main(void) { return check_flags() != 1; }\n",
        encoding="utf-8",
    )

    binary_path = tmp_path / "short_jump_sample.exe"
    run_command(
        [compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)],
        check=True,
    )
    original_execution = _run_pe(binary_path, runtime)
    expect(original_execution.returncode == 0)

    handler = PEHandler(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = ShortJumpPatchingPass(config={"probability": 1.0, "seed": 1337}).apply(binary)

    expect(result["total_patched"] == 1)
    expect(handler.fix_checksum())
    expect(handler.validate_integrity()[0])
    mutated_execution = _run_pe(binary_path, runtime)
    expect(mutated_execution.returncode == original_execution.returncode == 0)


def test_short_jump_patching_pe_x86_preserves_flags(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    source = tmp_path / "short_jump_x86_sample.c"
    source.write_text(
        "__attribute__((noinline)) int check_flags(void) {\n"
        "  unsigned int result;\n"
        "  __asm__ volatile(\n"
        '      "xorl %%ecx, %%ecx\\n\\t"\n'
        '      "movl $0, %%eax\\n\\t"\n'
        '      "cmpl $1, %%eax\\n\\t"\n'
        '      "jecxz 1f\\n\\t"\n'
        '      ".rept 8\\n\\tnop\\n\\t.endr\\n\\t"\n'
        '      "1:\\n\\t"\n'
        '      "setnz %%al\\n\\t"\n'
        '      "movzbl %%al, %%eax\\n\\t"\n'
        '      : "=a"(result) : : "ecx", "cc");\n'
        "  return (int)result;\n"
        "}\n"
        "int main(void) { return check_flags() != 1; }\n",
        encoding="utf-8",
    )

    binary_path = tmp_path / "short_jump_x86_sample.exe"
    run_command(
        [compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)],
        check=True,
    )
    original_execution = _run_pe(binary_path, runtime)
    expect(original_execution.returncode == 0)

    handler = PEHandler(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = ShortJumpPatchingPass(config={"probability": 1.0, "seed": 1337}).apply(binary)

    expect(result["total_patched"] == 1)
    expect(handler.fix_checksum())
    expect(handler.validate_integrity()[0])
    mutated_execution = _run_pe(binary_path, runtime)
    expect(mutated_execution.returncode == original_execution.returncode == 0)


def _build_pe_x86_nop_fixture(tmp_path: Path, compiler: str, optimization: str) -> Path:
    source = tmp_path / "pe_x86_nop.c"
    source.write_text(
        "#include <stdio.h>\n"
        "void nop_candidates(void);\n"
        'int main(void) { nop_candidates(); puts("pe-x86-nop"); return 42; }\n',
        encoding="ascii",
    )
    assembly = tmp_path / "pe_x86_nop.S"
    assembly.write_text(
        ".text\n"
        ".globl _nop_candidates\n"
        "_nop_candidates:\n"
        "    movl %eax, %eax\n"
        "    xchgl %ecx, %ecx\n"
        "    leal (%edx), %edx\n"
        "    movl %ebx, %ebx\n"
        "    movw %ax, %ax\n"
        "    movb %al, %al\n"
        "    ret\n",
        encoding="ascii",
    )
    binary_path = tmp_path / f"pe_x86_nop_O{optimization}.exe"
    run_command(
        [compiler, f"-O{optimization}", "-fno-inline", "-o", str(binary_path), str(source), str(assembly)],
        check=True,
        text=True,
    )
    return binary_path


def _pe_code_file_offsets(records: list[Any], sections: list[dict[str, Any]]) -> set[int]:
    expected: set[int] = set()
    for record in records:
        original = bytes.fromhex(record.original_bytes)
        mutated = bytes.fromhex(record.mutated_bytes)
        section = next(
            section
            for section in sections
            if int(section["vaddr"]) <= record.start_address
            and record.end_address < int(section["vaddr"]) + int(section["vsize"])
        )
        file_start = int(section["paddr"]) + record.start_address - int(section["vaddr"])
        expected.update(
            file_start + index
            for index, (before, after) in enumerate(zip(original, mutated, strict=True))
            if before != after
        )
    return expected


def _assert_pe_x86_nop_write_failure_rolls_back(
    tmp_path: Path,
    compiler: str,
    runtime: str | None,
    monkeypatch: pytest.MonkeyPatch,
    *,
    report_success: bool,
) -> None:
    fixture_dir = tmp_path / ("partial-success" if report_success else "partial-failure")
    fixture_dir.mkdir()
    binary_path = _build_pe_x86_nop_fixture(fixture_dir, compiler, "2")
    original_image = binary_path.read_bytes()
    original_execution = _run_pe(binary_path, runtime)
    attempted: set[int] = set()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        target = next(function for function in binary.get_functions() if "nop_candidates" in function.get("name", ""))
        candidate_addresses = {
            int(instruction["addr"])
            for instruction in binary.get_function_disasm(target["addr"])
            if instruction.get("bytes", "").lower() in _PE_X86_SAFE_NOP_BYTES
        }
        expect(len(candidate_addresses) == _PE_X86_SAFE_NOP_COUNT)
        real_write_bytes = binary.write_bytes

        def partial_write(write_address: int, data: bytes) -> bool:
            if write_address in candidate_addresses and write_address not in attempted and data == b"\x90\x90":
                attempted.add(write_address)
                expect(real_write_bytes(write_address, data[:1]))
                return report_success
            return real_write_bytes(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 3, "use_creative_nops": False, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        attempted == candidate_addresses
        and result["mutations_applied"] == 0
        and not mutation_pass.get_records()
        and binary_path.read_bytes() == original_image,
        f"partial PE x86 write was accepted or not restored: {result!r}, {attempted=}, {candidate_addresses=}",
    )
    expect(
        _pe_execution_observables(mutated_execution, runtime) == _pe_execution_observables(original_execution, runtime),
        "partial PE x86 write failure changed native execution observables",
    )


@pytest.mark.parametrize("optimization", ["0", "2"])
def test_nop_insertion_pe_x86_preserves_native_execution(
    tmp_path: Path, optimization: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    compiler, runtime = _pe_x86_toolchain()
    binary_path = _build_pe_x86_nop_fixture(tmp_path, compiler, optimization)
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    original_execution = _run_pe(binary_path, runtime)
    expect(
        _pe_execution_observables(original_execution, runtime)
        == ((42, b"pe-x86-nop\r\n") if runtime is not None else (42, b"pe-x86-nop\r\n", b"")),
        f"generated PE x86 fixture did not execute successfully: {original_execution!r}",
    )
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        sections = binary.get_sections()
        target = next(function for function in binary.get_functions() if "nop_candidates" in function.get("name", ""))
        mutation_pass = NopInsertionPass(
            {"probability": 1.0, "max_nops_per_function": 3, "use_creative_nops": False, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        records = [record for record in mutation_pass.get_records() if record.function_address == target["addr"]]
        binary.save()

    mutated_image = binary_path.read_bytes()
    changed_offsets = {
        index
        for index, (before, after) in enumerate(zip(original_image, mutated_image, strict=True))
        if before != after
    }
    supported_forms = {bytes.fromhex(record.original_bytes).hex() for record in records}
    expect(
        result["mutations_applied"] >= _PE_X86_SAFE_NOP_COUNT,
        f"PE x86 NOP insertion applied too few mutations: {result!r}",
    )
    expect(
        len(records) == _PE_X86_SAFE_NOP_COUNT and supported_forms == _PE_X86_SAFE_NOP_BYTES,
        f"safe forms were not all rewritten or unsafe forms were accepted: {records!r}",
    )
    expect(
        changed_offsets == _pe_code_file_offsets(records, sections),
        f"PE x86 NOP changed bytes outside mutation records: {changed_offsets=}, records={records!r}",
    )

    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        _pe_execution_observables(mutated_execution, runtime) == _pe_execution_observables(original_execution, runtime),
        f"PE x86 NOP insertion changed native observables: {original_execution!r}, {mutated_execution!r}",
    )
    _assert_pe_x86_nop_write_failure_rolls_back(tmp_path, compiler, runtime, monkeypatch, report_success=False)
    _assert_pe_x86_nop_write_failure_rolls_back(tmp_path, compiler, runtime, monkeypatch, report_success=True)


def test_nop_insertion_pe_x86_probability_zero_is_a_noop(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    binary_path = _build_pe_x86_nop_fixture(tmp_path, compiler, "2")
    original_image = binary_path.read_bytes()
    original_execution = _run_pe(binary_path, runtime)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = NopInsertionPass(
            {"probability": 0.0, "max_nops_per_function": 3, "use_creative_nops": False, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"probability=0 applied PE x86 NOPs: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete PE image")
    expect(
        _pe_execution_observables(mutated_execution, runtime) == _pe_execution_observables(original_execution, runtime),
        "probability=0 changed PE x86 execution observables",
    )


def test_nop_insertion_pe_x86_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    original_path = _build_pe_x86_nop_fixture(tmp_path, compiler, "2")
    original_image = original_path.read_bytes()
    original_execution = _run_pe(original_path, runtime)
    session = MorphSession(tmp_path / "pe-x86-nop-rollback")
    working_path = session.start(original_path)
    mutation_pass = NopInsertionPass(
        {"probability": 1.0, "max_nops_per_function": 3, "use_creative_nops": False, "seed": 1337}
    )
    validation_calls: list[dict[str, Any]] = []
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

    rejected_execution = _run_pe(working_path, runtime)
    expect(
        result["mutations_applied"] == 0 and len(validation_calls) == _PE_X86_SAFE_NOP_COUNT,
        f"rejected PE x86 NOP mutations were not all validated or were counted: {result!r}, {validation_calls!r}",
    )
    expect(not mutation_pass.get_records(), "rejected PE x86 NOP mutation retained records")
    expect(working_path.read_bytes() == original_image, "validation rejection did not restore the full PE image")
    expect(
        _pe_execution_observables(rejected_execution, runtime)
        == _pe_execution_observables(original_execution, runtime),
        "validation rejection changed PE x86 execution",
    )
    expect(session.cleanup(), "PE x86 NOP rollback session cleanup failed")

    error_session = MorphSession(tmp_path / "pe-x86-nop-validator-error")
    error_path = error_session.start(original_path)
    validation_errors: list[dict[str, Any]] = []

    def raise_validation_error(_binary: Any, record: dict[str, Any]) -> Any:
        validation_errors.append(record)
        raise RuntimeError("simulated validator failure")

    error_pass = NopInsertionPass(
        {"probability": 1.0, "max_nops_per_function": 3, "use_creative_nops": False, "seed": 1337}
    )
    error_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=raise_validation_error,
        ),
        session=error_session,
        checkpoint_per_mutation=True,
    )
    with Binary(error_path, writable=True) as binary:
        binary.analyze("aa")
        error_result = error_pass.apply(binary)
        binary.save()

    error_execution = _run_pe(error_path, runtime)
    expect(
        error_result["mutations_applied"] == 0
        and len(validation_errors) == _PE_X86_SAFE_NOP_COUNT
        and not error_pass.get_records()
        and error_path.read_bytes() == original_image
        and error_session.cleanup(),
        f"validator exception did not restore all PE x86 NOP candidates: {error_result!r}",
    )
    expect(
        _pe_execution_observables(error_execution, runtime) == _pe_execution_observables(original_execution, runtime),
        "validator exception changed PE x86 execution observables",
    )


@pytest.mark.integration
def test_nop_insertion_pe_armnt_thumb_probability_zero_is_a_full_image_noop(tmp_path: Path) -> None:
    binary_path = _copy_pe_armnt_nop_fixture(tmp_path)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        result = NopInsertionPass({"probability": 0.0, "max_nops_per_function": 1, "seed": 1337}).apply(binary)
        binary.save()

    expect(
        (architecture["format"], architecture["arch"], architecture["bits"]) == ("PE32", "arm", 16),
        f"fixture is not PE ARMNT Thumb: {architecture!r}",
    )
    expect(result["mutations_applied"] == 0, f"probability=0 applied PE ARMNT NOPs: {result!r}")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the complete PE ARMNT image")


@pytest.mark.integration
def test_nop_insertion_pe_armnt_thumb_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    binary_path = _copy_pe_armnt_nop_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 1, "seed": 1337})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        checkpoint_per_mutation=True,
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        result["mutations_applied"] == 0 and len(validation_calls) == 1,
        f"validator did not reject exactly one PE ARMNT candidate: {result!r}, {validation_calls!r}",
    )
    expect(not mutation_pass.get_records(), "rejected PE ARMNT NOP retained a mutation record")
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the complete PE ARMNT image")


@pytest.mark.integration
def test_nop_insertion_pe_armnt_thumb_partial_instruction_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path = _copy_pe_armnt_nop_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    partial_writes: list[int] = []
    mutation_pass = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 1, "seed": 1337})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        original_instructions: dict[int, bytes] = {}
        for function in binary.get_functions():
            for instruction in binary.get_function_disasm(function["addr"]):
                address = int(instruction.get("addr", 0))
                size = int(instruction.get("size", 0))
                if address and size:
                    original_instructions[address] = binary.read_bytes(address, size)
        write_bytes = binary.write_bytes

        def partial_instruction_write(address: int, data: bytes) -> bool:
            original = original_instructions.get(address)
            if original is not None and len(data) == len(original) and data != original:
                partial_writes.append(address)
                expect(write_bytes(address, data[:1]), "could not inject the partial Thumb instruction write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_instruction_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(len(partial_writes) == 1, f"partial Thumb write was not injected exactly once: {partial_writes!r}")
    expect(result["mutations_applied"] == 0, f"partial Thumb write was counted as a mutation: {result!r}")
    expect(not mutation_pass.get_records(), "partial Thumb write retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial Thumb write changed the complete PE ARMNT image")


def test_stack_strings_pe_x86_64_preserves_native_result(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    literal = b"stack-pe-native-evidence"
    checks = " || ".join(f"value[{index}] != {byte}" for index, byte in enumerate(literal))
    source = tmp_path / "stack_strings.c"
    source.write_text(
        "__attribute__((noinline)) int check_stack_string(const char *value) {\n"
        f"  return {checks} || value[{len(literal)}] != 0;\n"
        "}\n"
        '__asm__(".text\\n"\n'
        '        ".globl build_stack_string\\n"\n'
        '        "build_stack_string:\\n"\n'
        '        "sub $40, %rsp\\n"\n'
        '        "lea stack_string_native(%rip), %rcx\\n"\n'
        '        "call check_stack_string\\n"\n'
        '        "add $40, %rsp\\n"\n'
        '        "ret\\n"\n'
        '        ".section .rdata,\\"dr\\"\\n"\n'
        '        "stack_string_native:\\n"\n'
        '        ".asciz \\"stack-pe-native-evidence\\"\\n"\n'
        '        ".section .text\\n"\n'
        '        ".globl stack_string_cave\\n"\n'
        '        "stack_string_cave:\\n"\n'
        '        ".rept 512\\n\\tnop\\n\\t.endr\\n\\tret\\n");\n'
        "int build_stack_string(void);\n"
        "int main(void) { return build_stack_string(); }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "stack_strings.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = StackStringsPass(
            {"probability": 1.0, "max_strings": 1, "encoding": "xor_single", "interleave_junk": False}
        ).apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        result["mutations_applied"] == 1
        and literal not in binary_path.read_bytes()
        and mutated.returncode == original.returncode == 0,
        f"PE x86-64 stack-string rewrite failed: result={result}, original={original}, mutated={mutated}",
    )


def _build_pe_x86_stack_strings_fixture(tmp_path: Path) -> tuple[Path, str | None, bytes]:
    compiler, runtime = _pe_x86_toolchain()
    literal = b"stack-pe-x86-evidence"
    checks = " || ".join(f"value[{index}] != {byte}" for index, byte in enumerate(literal))
    source = tmp_path / "stack_strings_x86.c"
    source.write_text(
        "__attribute__((noinline)) int check_stack_string(const char *value) {\n"
        f"  return {checks} || value[{len(literal)}] != 0;\n"
        "}\n"
        '__asm__(".text\\n"'
        '        "_build_stack_string:\\n"'
        '        "push $_stack_string_native\\n"'
        '        "call _check_stack_string\\n"'
        '        "add $4, %esp\\n"'
        '        "ret\\n"'
        '        ".section .rdata,\\"dr\\"\\n"'
        '        "_stack_string_native:\\n"'
        f'        ".asciz \\"{literal.decode()}\\"\\n"'
        '        ".section .text\\n"'
        '        "_stack_string_x86_cave:\\n"'
        '        ".rept 512\\n\\tnop\\n\\t.endr\\n\\tret\\n");\n'
        "int build_stack_string(void);\n"
        "int main(void) { return build_stack_string(); }\n",
        encoding="ascii",
    )

    binary_path = tmp_path / "stack_strings_x86.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    with Binary(binary_path) as binary:
        header = binary.r2.cmdj("iHj").get("header", "")
        dll_characteristics = next(
            int(line.split(":", 1)[1], 0)
            for line in header.splitlines()
            if line.strip().startswith("DllCharacteristics :")
        )
        expect(dll_characteristics & 0x40, "PE x86 fixture must exercise ASLR relocation")
    handler = PEHandler(binary_path)
    expect(handler.fix_checksum(), "could not normalize the PE x86 fixture checksum")
    expect(handler.validate_integrity()[0], "PE x86 StackStrings fixture is not initially valid")
    _assert_pe_info_command_completes(binary_path)
    _assert_r2pipe_pe_commands_complete(binary_path)
    return binary_path, runtime, literal


def _pe_x86_stack_strings_pass(probability: float = 1.0) -> StackStringsPass:
    return StackStringsPass(
        {"probability": probability, "max_strings": 64, "encoding": "xor_single", "interleave_junk": False}
    )


def test_stack_strings_pe_x86_preserves_native_result(tmp_path: Path) -> None:
    binary_path, runtime, literal = _build_pe_x86_stack_strings_fixture(tmp_path)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        stack_pass = _pe_x86_stack_strings_pass()
        target = next(
            (
                string
                for section in binary.r2.cmdj("iSj") or []
                for string in stack_pass._find_strings_in_section(binary, section)
                if string["data"] == literal
            ),
            None,
        )
        reference = _find_string_reference(binary, target["address"]) if target is not None else None
        prepared = stack_pass._prepare_rewrite(binary, target) if target is not None else None
        cave = None
        if prepared is not None:
            cave = CodeCaveInjector(binary, min_cave_size=len(prepared.provisional)).find_cave_for_code(
                len(prepared.provisional), require_executable=True
            )
        preflight = {
            "target_address": target.get("address") if target is not None else None,
            "reference": repr(reference),
            "rewrite_prepared": prepared is not None,
            "executable_cave": repr(cave),
        }
        result = stack_pass.apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        result["mutations_applied"] == 1
        and literal not in binary_path.read_bytes()
        and mutated.returncode == original.returncode == 0,
        f"PE x86 stack-string rewrite failed: preflight={preflight}, result={result}, "
        f"original={original}, mutated={mutated}",
    )


def test_stack_strings_pe_x86_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path, runtime, literal = _build_pe_x86_stack_strings_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        stack_pass = _pe_x86_stack_strings_pass(probability=0.0)
        target = next(
            (
                string
                for section in binary.r2.cmdj("iSj") or []
                for string in stack_pass._find_strings_in_section(binary, section)
                if string["data"] == literal
            ),
            None,
        )
        expect(target is not None, "the fixture must expose its referenced literal for the no-op check")
        expect(stack_pass._prepare_rewrite(binary, target) is not None, "the fixture rewrite must be eligible")
        result = stack_pass.apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.validate_integrity()[0], "probability-zero no-op damaged PE integrity")
    expect(result["mutations_applied"] == 0 and not stack_pass.get_records())
    expect(binary_path.read_bytes() == original_image, "probability-zero PE x86 StackStrings changed the image")
    expect(
        _pe_execution_observables(_run_pe(binary_path, runtime), runtime)
        == _pe_execution_observables(original, runtime)
    )


def test_stack_strings_pe_x86_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime, _literal = _build_pe_x86_stack_strings_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        stack_pass = _pe_x86_stack_strings_pass()
        write_bytes = binary.write_bytes
        pristine_ranges: dict[tuple[int, int], bytes] = {}
        partial_failure_injected = False

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_failure_injected
            key = (address, len(data))
            pristine = pristine_ranges.setdefault(key, binary.read_bytes(address, len(data)))
            if data != pristine and not partial_failure_injected:
                partial_size = max(1, len(data) // 2)
                expect(partial_size < len(data), "PE x86 StackStrings write is too short for partial-write injection")
                expect(write_bytes(address, data[:partial_size]), "could not inject the partial PE x86 write")
                partial_failure_injected = True
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = stack_pass.apply(binary)
        binary.save()

    expect(partial_failure_injected, "the fixture did not reach a StackStrings transaction write")
    expect(result["mutations_applied"] == 0 and not stack_pass.get_records())
    expect(binary_path.read_bytes() == original_image, "partial PE x86 StackStrings write changed the image")
    expect(
        _pe_execution_observables(_run_pe(binary_path, runtime), runtime)
        == _pe_execution_observables(original, runtime)
    )


def test_stack_strings_pe_x86_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    binary_path, runtime, _literal = _build_pe_x86_stack_strings_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0)
    stack_pass = _pe_x86_stack_strings_pass()
    validations: list[dict[str, Any]] = []

    def reject_validation(_binary: object, record: dict[str, Any]) -> SimpleNamespace:
        validations.append(record)
        return SimpleNamespace(passed=False)

    stack_pass._validation_manager = SimpleNamespace(validate_mutation=reject_validation)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = stack_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the PE x86 StackStrings record")
    expect(result["mutations_applied"] == 0 and not stack_pass.get_records())
    expect(binary_path.read_bytes() == original_image, "validator rejection changed the PE x86 image")
    expect(
        _pe_execution_observables(_run_pe(binary_path, runtime), runtime)
        == _pe_execution_observables(original, runtime)
    )


def test_stack_strings_pe_x86_validator_exception_restores_full_image(tmp_path: Path) -> None:
    binary_path, runtime, _literal = _build_pe_x86_stack_strings_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0)

    validation_calls: list[dict[str, Any]] = []

    def fail_validation(_binary: object, record: dict[str, Any]) -> SimpleNamespace:
        validation_calls.append(record)
        raise RuntimeError("injected StackStrings validation exception")

    stack_pass = _pe_x86_stack_strings_pass()
    stack_pass._validation_manager = SimpleNamespace(validate_mutation=fail_validation)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = stack_pass.apply(binary)
        binary.save()

    expect(validation_calls, "validator did not inspect the PE x86 StackStrings record")
    expect(result["mutations_applied"] == 0 and not stack_pass.get_records())
    expect(binary_path.read_bytes() == original_image, "validator exception changed the PE x86 image")
    expect(
        _pe_execution_observables(_run_pe(binary_path, runtime), runtime)
        == _pe_execution_observables(original, runtime)
    )


def _build_anti_disassembly_pe_fixture(tmp_path: Path, compiler: str, architecture: str) -> Path:
    functions = "\n".join(
        f"__attribute__((noinline)) int candidate_{index}(int value) {{ return value + {index + 1}; }}"
        for index in range(12)
    )
    source = tmp_path / f"anti_disassembly_{architecture}.c"
    source.write_text(
        f"{functions}\n"
        '__asm__(".text\\n"'
        '        "_anti_disassembly_x86_cave:\\n"'
        '        " .rept 512\\n\\tnop\\n\\t.endr\\n\\tret\\n");\n'
        "int main(void) {\n"
        "  int total = 0;\n"
        + "\n".join(f"  total += candidate_{index}({index});" for index in range(12))
        + "\n  return total == 0;\n}\n",
        encoding="ascii",
    )
    binary_path = tmp_path / f"anti_disassembly_{architecture}.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path


def _run_anti_disassembly_pe_native_result(
    tmp_path: Path,
    compiler: str,
    runtime: str | None,
    architecture: str,
) -> None:
    binary_path = _build_anti_disassembly_pe_fixture(tmp_path, compiler, architecture)
    _assert_pe_info_command_completes(binary_path)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 1337}).apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        result["total_injections"] > 0 and mutated.returncode == original.returncode == 0,
        f"PE {architecture} anti-disassembly rewrite failed: result={result}, original={original}, mutated={mutated}",
    )


def test_anti_disassembly_pe_x86_preserves_native_result(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    _run_anti_disassembly_pe_native_result(tmp_path, compiler, runtime, "x86")


def test_anti_disassembly_pe_x86_64_preserves_native_result(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    _run_anti_disassembly_pe_native_result(tmp_path, compiler, runtime, "x86_64")


def test_pe_x86_64_anti_disassembly_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    binary_path = _build_anti_disassembly_pe_fixture(tmp_path, compiler, "x86_64")
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, "original PE anti-disassembly fixture failed")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = AntiDisassemblyPass({"probability": 0.0, "max_injections": 1})
        result = mutation_pass.apply(binary)

    expect(result["total_injections"] == 0, f"probability=0 applied an anti-disassembly mutation: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained anti-disassembly records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the PE image")
    unchanged = _run_pe(binary_path, runtime)
    expect((unchanged.returncode, unchanged.stdout) == (original.returncode, original.stdout))


def test_pe_x86_64_anti_disassembly_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    binary_path = _build_anti_disassembly_pe_fixture(tmp_path, compiler, "x86_64")
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, "original PE anti-disassembly fixture failed")
    validation_calls: list[dict[str, Any]] = []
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

    expect(validation_calls, "anti-disassembly validation rejection was not exercised")
    expect(result["total_injections"] == 0, f"rejected decoys were reported as applied: {result!r}")
    expect(not mutation_pass.get_records(), "rejected anti-disassembly decoys remained recorded")
    expect(binary_path.read_bytes() == original_image, "validation rejection did not restore the full PE image")
    unchanged = _run_pe(binary_path, runtime)
    expect((unchanged.returncode, unchanged.stdout) == (original.returncode, original.stdout))


def test_pe_x86_anti_disassembly_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    binary_path = _build_anti_disassembly_pe_fixture(tmp_path, compiler, "x86")
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, "original PE x86 anti-disassembly fixture failed")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = AntiDisassemblyPass({"probability": 0.0, "max_injections": 1})
        result = mutation_pass.apply(binary)

    expect(result["total_injections"] == 0, f"probability=0 applied an anti-disassembly mutation: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained anti-disassembly records")
    expect(binary_path.read_bytes() == original_image, "probability=0 changed the PE image")
    unchanged = _run_pe(binary_path, runtime)
    expect((unchanged.returncode, unchanged.stdout) == (original.returncode, original.stdout))


def test_pe_x86_anti_disassembly_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    binary_path = _build_anti_disassembly_pe_fixture(tmp_path, compiler, "x86")
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, "original PE x86 anti-disassembly fixture failed")
    validation_calls: list[dict[str, Any]] = []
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

    expect(validation_calls, "anti-disassembly validation rejection was not exercised")
    expect(result["total_injections"] == 0, f"rejected decoys were reported as applied: {result!r}")
    expect(not mutation_pass.get_records(), "rejected anti-disassembly decoys remained recorded")
    expect(binary_path.read_bytes() == original_image, "validation rejection did not restore the full PE image")
    unchanged = _run_pe(binary_path, runtime)
    expect((unchanged.returncode, unchanged.stdout) == (original.returncode, original.stdout))


@pytest.mark.parametrize("architecture", ("x86-64", "x86"), ids=("x86-64", "x86"))
def test_dead_code_injection_pe_preserves_native_execution(tmp_path: Path, architecture: str) -> None:
    compiler, runtime = _pe_toolchain() if architecture == "x86-64" else _pe_x86_toolchain()
    source = tmp_path / f"dead_code_{architecture}.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        '  __asm__ volatile(".rept 20\\n\\tnop\\n\\t.endr\\n\\t");\n'
        "  return value + 1;\n"
        "}\n"
        'int main(void) { printf("%d\\n", transform(41)); return 0; }\n',
        encoding="ascii",
    )
    binary_path = tmp_path / f"dead_code_{architecture}.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(
        original.returncode == 0 and original.stdout.rstrip(b"\r\n") == b"42",
        f"PE {architecture} original execution differed: {(original.returncode, original.stdout)!r}",
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = DeadCodeInjectionPass(
            {
                "max_injections_per_function": 1,
                "probability": 1.0,
                "min_padding_size": 16,
                "code_complexity": "medium",
                "seed": 1338,
            }
        ).apply(binary)

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0, f"PE {architecture} dead-code injection did not apply: {result}")
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        f"PE {architecture} dead-code injection changed execution observables",
    )


def test_pattern_substitution_pe_x86_64_preserves_native_observables(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    source = tmp_path / "pattern_substitution.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  volatile int result = value + 1;\n"
        '  __asm__ volatile("mov %%r8, %%r9\\n" ::: "r9");\n'
        "  return result;\n"
        "}\n"
        'int main(void) { printf("%d\\n", transform(41)); return 0; }\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "pattern_substitution.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0 and original.stdout.rstrip(b"\r\n") == b"42")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = PatternSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 20, "seed": 1337}
        ).apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0, f"PE pattern substitution did not apply: {result}")
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        "PE pattern substitution changed native execution observables",
    )


def _build_pe_pattern_substitution_fixture(tmp_path: Path, architecture: str) -> tuple[Path, str | None]:
    compiler, runtime = _pe_toolchain() if architecture == "x86-64" else _pe_x86_toolchain()
    source = tmp_path / f"pattern_substitution_{architecture.replace('-', '_')}.c"
    if architecture == "x86-64":
        source.write_text(
            "#include <stdio.h>\n"
            "__attribute__((noinline)) int transform(int value) {\n"
            "  volatile int result = value + 1;\n"
            '  __asm__ volatile("mov %%r8, %%r9\\n" ::: "r9");\n'
            "  return result;\n"
            "}\n"
            'int main(void) { printf("%d\\n", transform(41)); return 0; }\n',
            encoding="ascii",
        )
        binary_path = tmp_path / "pattern_substitution_x86_64.exe"
    else:
        source.write_text(
            "__attribute__((noinline)) int transform(int value) {\n"
            '  __asm__ volatile("andl $0, %0" : "+r"(value) : : "cc");\n'
            "  return value + 42;\n"
            "}\n"
            "int main(void) { return transform(41) != 42; }\n",
            encoding="ascii",
        )
        binary_path = tmp_path / "pattern_substitution_x86.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path, runtime


@pytest.mark.parametrize("architecture", ("x86", "x86-64"), ids=("x86", "x86_64"))
def test_pattern_substitution_pe_probability_zero_is_full_image_noop(tmp_path: Path, architecture: str) -> None:
    binary_path, runtime = _build_pe_pattern_substitution_fixture(tmp_path, architecture)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = PatternSubstitutionPass({"probability": 0.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        binary.save()

    after = _run_pe(binary_path, runtime)
    expect(
        result["mutations_applied"] == 0 and not mutation_pass.get_records(),
        f"PE {architecture} zero probability mutated: {result!r}",
    )
    expect(binary_path.read_bytes() == original_image, f"PE {architecture} zero probability changed the full image")
    expect(
        _pe_execution_observables(after, runtime) == _pe_execution_observables(original, runtime),
        f"PE {architecture} zero probability changed native observables",
    )


@pytest.mark.parametrize("architecture", ("x86", "x86-64"), ids=("x86", "x86_64"))
def test_pattern_substitution_pe_partial_write_restores_full_image(
    tmp_path: Path, architecture: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_pe_pattern_substitution_fixture(tmp_path, architecture)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    attempted_addresses: set[int] = set()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address not in attempted_addresses:
                attempted_addresses.add(address)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            return bool(write_bytes(address, data))

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = PatternSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": 0})
        result = mutation_pass.apply(binary)
        binary.save()

    after = _run_pe(binary_path, runtime)
    expect(attempted_addresses, f"PE {architecture} PatternSubstitution did not attempt a write")
    expect(
        result["mutations_applied"] == 0,
        f"partial PE {architecture} PatternSubstitution was counted: {result!r}",
    )
    expect(not mutation_pass.get_records(), f"partial PE {architecture} PatternSubstitution retained records")
    expect(binary_path.read_bytes() == original_image, f"partial PE {architecture} write changed the full image")
    expect(
        _pe_execution_observables(after, runtime) == _pe_execution_observables(original, runtime),
        f"partial PE {architecture} write changed native observables",
    )


@pytest.mark.parametrize("architecture", ("x86", "x86-64"), ids=("x86", "x86_64"))
def test_pattern_substitution_pe_validation_rejection_restores_full_image(tmp_path: Path, architecture: str) -> None:
    original_path, runtime = _build_pe_pattern_substitution_fixture(tmp_path, architecture)
    original_image = original_path.read_bytes()
    original = _run_pe(original_path, runtime)
    session = MorphSession(tmp_path / f"pe-{architecture}-pattern-substitution-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = PatternSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1, "seed": 0})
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

    rejected = _run_pe(working_path, runtime)
    expect(
        result["mutations_applied"] == 0,
        f"rejected PE {architecture} PatternSubstitution was counted: {result!r}",
    )
    expect(validation_calls, f"PE {architecture} PatternSubstitution did not reach validation")
    expect(not mutation_pass.get_records(), f"rejected PE {architecture} PatternSubstitution retained records")
    expect(working_path.read_bytes() == original_image, f"rejected PE {architecture} mutation changed the full image")
    expect(
        _pe_execution_observables(rejected, runtime) == _pe_execution_observables(original, runtime),
        f"rejected PE {architecture} mutation changed native observables",
    )
    expect(session.cleanup(), f"PE {architecture} PatternSubstitution rollback session cleanup failed")


def test_data_flow_mutation_pe_x86_64_preserves_native_observables(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    source = tmp_path / "data_flow_mutation.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) long long transform(long long value) {\n"
        '  __asm__ volatile("movq %0, %%r10\\n\\taddq $7, %0" : "+r"(value) : : "r10", "cc");\n'
        "  return value;\n"
        "}\n"
        'int main(void) { printf("%lld\\n", transform(35)); return transform(35) != 42; }\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "data_flow_mutation.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(
        original.returncode == 0 and original.stdout.rstrip(b"\r\n") == b"42",
        f"generated PE x86-64 data-flow fixture did not run correctly: {original!r}",
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261203}).apply(
            binary
        )
        binary.save()

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0, f"PE x86-64 data-flow mutation did not apply: {result}")
    expect(result["liveness_analysis_used"] > 0 and result["use_liveness"] is True)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        "PE x86-64 data-flow mutation changed native execution observables",
    )


def test_code_mobility_pe_x86_64_preserves_native_observables(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    source = tmp_path / "code_mobility.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  if (value > 9) value = value * 3 + 2; else value += 11;\n"
        "  value += 5;\n"
        "  value ^= 0x1234;\n"
        "  value += 7;\n"
        "  return value;\n"
        "}\n"
        '__asm__(".text\\n"'
        '        "_code_mobility_x86_cave:\\n"'
        '        " .rept 512\\n\\tnop\\n\\t.endr\\n\\tret\\n");\n'
        'int main(void) { printf("%d\\n", transform(11)); return 0; }\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "code_mobility.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"generated PE x86-64 fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeMobilityPass({"probability": 1.0, "seed": 20261203}).apply(binary)
        binary.save()

    moved = _run_pe(binary_path, runtime)
    expect(result["blocks_moved"] > 0, f"PE x86-64 code mobility moved no blocks: {result!r}")
    expected_observables = (original.returncode, original.stdout)
    moved_observables = (moved.returncode, moved.stdout)
    # Wine emits host-side startup diagnostics on stderr; Windows CI checks native stderr.
    if runtime is None:
        expected_observables += (original.stderr,)
        moved_observables += (moved.stderr,)
    expect(
        moved_observables == expected_observables,
        f"PE x86-64 code mobility changed native execution: {original=}, {moved=}, {result=}",
    )


def _build_code_mobility_pe_x86_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _pe_x86_toolchain()
    source = tmp_path / "code_mobility_x86.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  if (value > 9) value = value * 3 + 2; else value += 11;\n"
        "  value += 5;\n"
        "  value ^= 0x1234;\n"
        "  value += 7;\n"
        "  return value;\n"
        "}\n"
        '__asm__(".text\\n"'
        '        "_code_mobility_x86_cave:\\n"'
        '        " .rept 512\\n\\tnop\\n\\t.endr\\n\\tret\\n");\n'
        'int main(void) { printf("%d\\n", transform(11)); return 0; }\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "code_mobility_x86.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path, runtime


def test_code_mobility_pe_x86_preserves_native_observables(tmp_path: Path) -> None:
    binary_path, runtime = _build_code_mobility_pe_x86_fixture(tmp_path)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"generated PE x86 fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = CodeMobilityPass({"probability": 1.0, "seed": 20261203}).apply(binary)
        binary.save()

    moved = _run_pe(binary_path, runtime)
    expect(result["blocks_moved"] > 0, f"PE x86 code mobility moved no blocks: {result!r}")
    expected_observables = (original.returncode, original.stdout)
    moved_observables = (moved.returncode, moved.stdout)
    # Wine emits host-side startup diagnostics on stderr; Windows CI checks native stderr.
    if runtime is None:
        expected_observables += (original.stderr,)
        moved_observables += (moved.stderr,)
    expect(
        moved_observables == expected_observables,
        f"PE x86 code mobility changed native execution: {original=}, {moved=}, {result=}",
    )


def test_pe_x86_code_mobility_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    binary_path, runtime = _build_code_mobility_pe_x86_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"generated PE x86 fixture failed: {original!r}")

    mutation_pass = CodeMobilityPass({"probability": 0.0, "seed": 20261203})
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["blocks_moved"] == 0, f"probability-zero PE x86 code mobility moved blocks: {result!r}")
    expect(not mutation_pass.get_records(), "probability-zero PE x86 code mobility retained mutation records")
    expect(binary_path.read_bytes() == original_image, "probability-zero PE x86 code mobility changed the image")
    after = _run_pe(binary_path, runtime)
    expect(
        _pe_execution_observables(after, runtime) == _pe_execution_observables(original, runtime),
        "probability-zero PE x86 code mobility changed native execution",
    )


def test_pe_x86_code_mobility_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_code_mobility_pe_x86_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"generated PE x86 fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = CodeMobilityPass({"probability": 1.0, "seed": 20261203})
        write_bytes = binary.write_bytes
        mutation_writes: list[tuple[int, bytes]] = []
        pristine_ranges: dict[tuple[int, int], bytes] = {}
        partial_failure_injected = False

        def partial_entry_failure(address: int, data: bytes) -> bool:
            nonlocal partial_failure_injected
            key = (address, len(data))
            original_at_address = pristine_ranges.setdefault(key, binary.read_bytes(address, len(data)))
            if bytes(data) == original_at_address:
                return write_bytes(address, data)

            mutation_writes.append((address, bytes(data)))
            if len(mutation_writes) == _CODE_MOBILITY_CAVE_WRITE_INDEX:
                return write_bytes(address, data)
            if len(mutation_writes) == _CODE_MOBILITY_ENTRY_WRITE_INDEX:
                expect(
                    len(data) > 1,
                    "PE x86 CodeMobility entry write was too short to inject a partial write",
                )
                partial_size = max(1, len(data) // 2)
                expect(partial_size < len(data), "PE x86 CodeMobility partial write covered the full entry range")
                expect(
                    write_bytes(address, data[:partial_size]),
                    "could not inject the partial PE x86 CodeMobility entry write",
                )
                partial_failure_injected = True
                return False
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_entry_failure)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_failure_injected, f"fixture did not reach a partial entry write: {mutation_writes!r}")
    expect(
        len(mutation_writes) >= _CODE_MOBILITY_ENTRY_WRITE_INDEX,
        f"fixture did not reach both cave and entry writes: {mutation_writes!r}",
    )
    expect(
        mutation_writes[0][0] != mutation_writes[1][0],
        f"fixture did not write the cave before the entry: {mutation_writes!r}",
    )
    expect(result["blocks_moved"] == 0, f"failed PE x86 CodeMobility transaction was counted: {result!r}")
    expect(not mutation_pass.get_records(), "failed PE x86 CodeMobility transaction retained mutation records")
    expect(binary_path.read_bytes() == original_image, "partial PE x86 CodeMobility write changed the image")
    after = _run_pe(binary_path, runtime)
    expect(
        _pe_execution_observables(after, runtime) == _pe_execution_observables(original, runtime),
        "partial PE x86 CodeMobility rollback changed native execution",
    )


def _build_function_outlining_pe_x86_fixture(tmp_path: Path) -> tuple[Path, str | None]:
    compiler, runtime = _pe_x86_toolchain()
    source = tmp_path / "function_outlining_x86.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  if (value > 9) value = value * 3 + 2; else value += 11;\n"
        "  if (value & 1) value ^= 0x1234; else value += 7;\n"
        "  value += 5;\n"
        "  return value;\n"
        "}\n"
        '__asm__(".text\\n"'
        '        "function_outlining_x86_cave:\\n"'
        '        " .rept 512\\n\\tnop\\n\\t.endr\\n\\tret\\n");\n'
        'int main(void) { printf("%d\\n", transform(11)); return 0; }\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "function_outlining_x86.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path, runtime


def test_function_outlining_pe_x86_preserves_native_observables(tmp_path: Path) -> None:
    binary_path, runtime = _build_function_outlining_pe_x86_fixture(tmp_path)
    shutil.copy2(binary_path, binary_path.with_suffix(".original.exe"))
    original_bytes = binary_path.read_bytes()
    image = PEHandler(binary_path)._parse_lief()
    expect(image is not None, "PE loader relocation metadata is required")
    relocation_fields = [
        (int(image.rva_to_offset(entry.address)), (int(entry.size) + 7) // 8)
        for block in image.relocations
        for entry in block.entries
        if entry.size
    ]
    expect(bool(relocation_fields), "fixture must exercise PE loader fixups")
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"generated PE x86 outlining fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = FunctionOutliningPass({"probability": 1.0, "seed": 20261204}).apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    outlined_bytes = binary_path.read_bytes()
    for offset, size in relocation_fields:
        expect(
            outlined_bytes[offset : offset + size] == original_bytes[offset : offset + size],
            f"function outlining changed a PE loader fixup at file offset {offset:#x}",
        )
    outlined = _run_pe(binary_path, runtime)
    expect(
        result["chunks_relocated"] > 0,
        f"PE x86 function outlining relocated no chunks: {result!r}",
    )
    expected_observables = (original.returncode, original.stdout)
    outlined_observables = (outlined.returncode, outlined.stdout)
    if runtime is None:
        expected_observables += (original.stderr,)
        outlined_observables += (outlined.stderr,)
    expect(
        outlined_observables == expected_observables,
        f"PE x86 function outlining changed native execution: {original=}, {outlined=}, {result=}",
    )


@pytest.mark.integration
def test_pe_x86_function_outlining_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    binary_path, runtime = _build_function_outlining_pe_x86_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"original PE x86 fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = FunctionOutliningPass({"probability": 0.0, "seed": 20261204})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["chunks_relocated"] == 0, f"probability-zero FunctionOutlining moved chunks: {result!r}")
    expect(not mutation_pass.get_records(), "probability-zero FunctionOutlining retained mutation records")
    expect(binary_path.read_bytes() == original_image, "probability-zero FunctionOutlining changed the PE image")
    after = _run_pe(binary_path, runtime)
    expect(
        _pe_execution_observables(after, runtime) == _pe_execution_observables(original, runtime),
        "probability-zero FunctionOutlining changed native execution",
    )


@pytest.mark.integration
def test_pe_x86_function_outlining_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_function_outlining_pe_x86_fixture(tmp_path)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"original PE x86 fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        real_write_bytes = binary.write_bytes
        pending_rollbacks: dict[int, bytes] = {}
        partial_failures: list[tuple[int, bytes]] = []

        def inject_partial_write_failure(address: int, payload: bytes) -> bool:
            rollback = pending_rollbacks.get(address)
            if rollback is not None and payload == rollback:
                pending_rollbacks.pop(address)
                return real_write_bytes(address, payload)

            before = binary.read_bytes(address, len(payload))
            if payload == before:
                return real_write_bytes(address, payload)

            first_change = next(
                (index for index, pair in enumerate(zip(before, payload, strict=True)) if pair[0] != pair[1]), None
            )
            if first_change is None:
                raise AssertionError("failure injection found no changed relocation byte")
            prefix_length = first_change + 1
            expect(real_write_bytes(address, payload[:prefix_length]), "could not inject partial PE x86 write")
            expect(
                binary.read_bytes(address, prefix_length) == payload[:prefix_length],
                "failure injection did not leave the intended partial relocation bytes",
            )
            pending_rollbacks[address] = before
            partial_failures.append((address, bytes(payload)))
            return False

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write_failure)
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "seed": 20261204})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    expect(bool(partial_failures), "FunctionOutlining did not reach a changed PE x86 relocation write")
    expect(result["chunks_relocated"] == 0, f"FunctionOutlining accepted a rejected partial write: {result!r}")
    expect(not records, "partial-write failure retained FunctionOutlining records")
    expect(not pending_rollbacks, f"partial-write rollback was not completed for {pending_rollbacks!r}")
    expect(binary_path.read_bytes() == original_image, "partial FunctionOutlining write failed to restore full image")
    after = _run_pe(binary_path, runtime)
    expect(
        _pe_execution_observables(after, runtime) == _pe_execution_observables(original, runtime),
        "partial-write rollback changed PE x86 execution",
    )


@pytest.mark.integration
def test_pe_x86_function_outlining_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    source_path, runtime = _build_function_outlining_pe_x86_fixture(tmp_path)
    original_image = source_path.read_bytes()
    original = _run_pe(source_path, runtime)
    expect(original.returncode == 0, f"original PE x86 fixture failed: {original!r}")
    session = MorphSession(tmp_path / "pe-x86-function-outlining-validation-rollback")
    working_path = session.start(source_path)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = FunctionOutliningPass({"probability": 1.0, "seed": 20261204})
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

    rejected = _run_pe(working_path, runtime)
    expect(validation_calls, "PE x86 FunctionOutlining did not reach validation")
    expect(result["chunks_relocated"] == 0, f"rejected FunctionOutlining was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained FunctionOutlining records")
    expect(working_path.read_bytes() == original_image, "validation rejection changed the complete PE x86 image")
    expect(
        _pe_execution_observables(rejected, runtime) == _pe_execution_observables(original, runtime),
        "validation rejection changed PE x86 execution",
    )
    expect(session.cleanup(), "PE x86 FunctionOutlining validation session cleanup failed")


@pytest.mark.integration
def test_pe_x86_function_outlining_validation_exception_restores_full_image(tmp_path: Path) -> None:
    source_path, runtime = _build_function_outlining_pe_x86_fixture(tmp_path)
    original_image = source_path.read_bytes()
    original = _run_pe(source_path, runtime)
    expect(original.returncode == 0, f"original PE x86 fixture failed: {original!r}")
    session = MorphSession(tmp_path / "pe-x86-function-outlining-validation-exception")
    working_path = session.start(source_path)
    validation_calls: list[dict[str, Any]] = []

    def raise_validation_error(_binary: Any, record: dict[str, Any]) -> Any:
        validation_calls.append(record)
        raise RuntimeError("injected FunctionOutlining validation failure")

    mutation_pass = FunctionOutliningPass({"probability": 1.0, "seed": 20261204})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=raise_validation_error,
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with (
        Binary(working_path, writable=True) as binary,
        pytest.raises(RuntimeError, match="injected FunctionOutlining validation failure"),
    ):
        binary.analyze("aaa")
        mutation_pass.apply(binary)

    expect(validation_calls, "PE x86 FunctionOutlining did not reach the raising validator")
    expect(not mutation_pass.get_records(), "validation exception retained FunctionOutlining records")
    expect(working_path.read_bytes() == original_image, "validation exception changed the complete PE x86 image")
    unchanged = _run_pe(working_path, runtime)
    expect(
        _pe_execution_observables(unchanged, runtime) == _pe_execution_observables(original, runtime),
        "validation exception changed PE x86 execution",
    )
    expect(session.cleanup(), "PE x86 FunctionOutlining validation-exception session cleanup failed")


def test_function_outlining_pe_x86_64_preserves_native_observables(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    source = tmp_path / "function_outlining_x86_64.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((naked,noinline)) int transform(int value) {\n"
        '  __asm__ volatile("cmp $9, %ecx\\n\\t"'
        '                  "jle 1f\\n\\t"'
        '                  "lea 2(%rcx,%rcx,2), %eax\\n\\t"'
        '                  "jmp 2f\\n"'
        '                  "1:\\n\\tlea 11(%rcx), %eax\\n"'
        '                  "2:\\n\\ttest $1, %eax\\n\\t"'
        '                  "jz 3f\\n\\t"'
        '                  "xor $0x1234, %eax\\n"'
        '                  "3:\\n\\tadd $5, %eax\\n\\tret\\n");\n'
        "}\n"
        '__asm__(".text\\n"'
        '        "function_outlining_x86_64_cave:\\n"'
        '        " .rept 512\\n\\tnop\\n\\t.endr\\n\\tret\\n");\n'
        'int main(void) { printf("%d\\n", transform(11)); return 0; }\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "function_outlining_x86_64.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"generated PE x86-64 outlining fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = FunctionOutliningPass({"probability": 1.0, "seed": 20261204}).apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    outlined = _run_pe(binary_path, runtime)
    expect(
        result["chunks_relocated"] > 0,
        f"PE x86-64 function outlining relocated no chunks: {result!r}",
    )
    expected_observables = (original.returncode, original.stdout)
    outlined_observables = (outlined.returncode, outlined.stdout)
    if runtime is None:
        expected_observables += (original.stderr,)
        outlined_observables += (outlined.stderr,)
    expect(
        outlined_observables == expected_observables,
        f"PE x86-64 function outlining changed native execution: {original=}, {outlined=}, {result=}",
    )


def _build_opaque_predicates_pe_fixture(compiler: str, tmp_path: Path, architecture: str) -> Path:
    source = tmp_path / f"opaque_predicates_{architecture}.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  if (value > 9) value = value * 3 + 2; else value += 11;\n"
        "  value += 5;\n"
        "  if (value & 1) value ^= 0x1234; else value += 7;\n"
        "  return value;\n"
        "}\n"
        '__asm__(".text\\n"'
        '        "1:\\n"'
        '        " .rept 512\\n\\tnop\\n\\t.endr\\n\\tret\\n");\n'
        "int main(void) {\n"
        "  int inputs[] = {-20, 0, 9, 10, 17, 42};\n"
        "  for (unsigned i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {\n"
        '    printf("%d\\n", transform(inputs[i]));\n'
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    binary_path = tmp_path / f"opaque_predicates_{architecture}.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path


def _assert_opaque_predicates_pe_preserves_native_observables(
    compiler: str,
    runtime: str | None,
    tmp_path: Path,
    architecture: str,
) -> None:
    binary_path = _build_opaque_predicates_pe_fixture(compiler, tmp_path, architecture)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"generated PE {architecture} fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 1.0, "seed": 20261204}).apply(
            binary
        )
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(result["mutations_applied"] > 0, f"PE {architecture} opaque predicates did not apply: {result!r}")
    expected_observables = (original.returncode, original.stdout)
    mutated_observables = (mutated.returncode, mutated.stdout)
    # Wine emits host-side startup diagnostics on stderr; Windows CI checks native stderr.
    if runtime is None:
        expected_observables += (original.stderr,)
        mutated_observables += (mutated.stderr,)
    expect(
        mutated_observables == expected_observables,
        f"PE {architecture} opaque predicates changed native execution: {original=}, {mutated=}, {result=}",
    )


def test_opaque_predicates_pe_x86_preserves_native_observables(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    _assert_opaque_predicates_pe_preserves_native_observables(compiler, runtime, tmp_path, "x86")


def test_opaque_predicates_pe_x86_64_preserves_native_observables(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    _assert_opaque_predicates_pe_preserves_native_observables(compiler, runtime, tmp_path, "x86_64")


@pytest.mark.integration
@pytest.mark.parametrize("architecture", ["x86", "x86_64"])
def test_opaque_predicates_pe_probability_zero_is_full_image_noop(tmp_path: Path, architecture: str) -> None:
    compiler, _runtime = _pe_x86_toolchain() if architecture == "x86" else _pe_toolchain()
    binary_path = _build_opaque_predicates_pe_fixture(compiler, tmp_path, architecture)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 0.0, "seed": 20261204})
        result = mutation.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"PE {architecture} zero-probability run mutated: {result!r}")
    expect(not mutation.get_records(), f"PE {architecture} zero-probability run retained mutation records")
    expect(binary_path.read_bytes() == original_image, f"PE {architecture} zero-probability run changed the image")


@pytest.mark.integration
@pytest.mark.parametrize("architecture", ["x86", "x86_64"])
def test_opaque_predicates_pe_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, architecture: str
) -> None:
    compiler, _runtime = _pe_x86_toolchain() if architecture == "x86" else _pe_toolchain()
    binary_path = _build_opaque_predicates_pe_fixture(compiler, tmp_path, architecture)
    original_image = binary_path.read_bytes()
    partial_writes: list[int] = []

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address not in partial_writes and len(data) > 1:
                partial_writes.append(address)
                expect(write_bytes(address, data[: len(data) // 2]), "could not inject partial predicate write")
                return True
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 1.0, "seed": 20261204})
        result = mutation.apply(binary)
        binary.save()

    expect(partial_writes, f"PE {architecture} partial predicate write was not injected")
    expect(result["mutations_applied"] == 0, f"PE {architecture} partial predicate write was counted: {result!r}")
    expect(not mutation.get_records(), f"PE {architecture} partial predicate write retained records")
    expect(
        binary_path.read_bytes() == original_image,
        f"PE {architecture} partial write changed the full image: {result=}, {partial_writes=}, "
        f"records={mutation.get_records()!r}",
    )


@pytest.mark.integration
@pytest.mark.parametrize("architecture", ["x86", "x86_64"])
def test_opaque_predicates_pe_validation_rejection_restores_full_image(tmp_path: Path, architecture: str) -> None:
    compiler, _runtime = _pe_x86_toolchain() if architecture == "x86" else _pe_toolchain()
    binary_path = _build_opaque_predicates_pe_fixture(compiler, tmp_path, architecture)
    original_image = binary_path.read_bytes()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 1.0, "seed": 20261204})
        mutation._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda *_args: SimpleNamespace(passed=False),
        )
        result = mutation.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"PE {architecture} rejected predicate was counted: {result!r}")
    expect(not mutation.get_records(), f"PE {architecture} validation rejection retained records")
    expect(binary_path.read_bytes() == original_image, f"PE {architecture} validation rejection changed the image")


def _build_control_flow_flattening_pe_fixture(compiler: str, tmp_path: Path, architecture: str) -> Path:
    source = tmp_path / f"control_flow_flattening_{architecture}.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  volatile int result;\n"
        "  if (value > 9) result = value * 3 + 2; else result = value + 11;\n"
        '  __asm__ volatile(".rept 16\\n\\tnop\\n\\t.endr" ::: "memory");\n'
        "  if (result & 1) result ^= 0x1234; else result += 7;\n"
        "  return result + value;\n"
        "}\n"
        '__asm__(".text\\n" "1:\\n" " .rept 512\\n\\tnop\\n\\t.endr\\n\\tret\\n");\n'
        "int main(void) {\n"
        "  int inputs[] = {-20, 0, 9, 10, 17, 42};\n"
        "  for (unsigned i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {\n"
        '    printf("%d\\n", transform(inputs[i]));\n'
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    binary_path = tmp_path / f"control_flow_flattening_{architecture}.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path


def _assert_control_flow_flattening_pe_preserves_native_observables(
    compiler: str,
    runtime: str | None,
    tmp_path: Path,
    architecture: str,
) -> None:
    binary_path = _build_control_flow_flattening_pe_fixture(compiler, tmp_path, architecture)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"generated PE {architecture} fixture failed: {original!r}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = ControlFlowFlatteningPass(
            {
                "probability": 1.0,
                "seed": 20261205,
                "min_blocks_required": 3,
                # Native Windows can rank imported CRT functions ahead of the fixture.
                "max_functions_to_flatten": 128,
                "opaque_density": 4,
            }
        ).apply(binary)
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        result["opaque_predicates_added"] > 0,
        f"PE {architecture} CFF inserted no predicate into its NOP sled: {result!r}",
    )
    expected_observables = (original.returncode, original.stdout)
    mutated_observables = (mutated.returncode, mutated.stdout)
    # Wine emits host-side startup diagnostics on stderr; Windows CI checks native stderr.
    if runtime is None:
        expected_observables += (original.stderr,)
        mutated_observables += (mutated.stderr,)
    expect(
        mutated_observables == expected_observables,
        f"PE {architecture} control-flow flattening changed native execution: {original=}, {mutated=}, {result=}",
    )


def test_control_flow_flattening_pe_x86_preserves_native_observables(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    _assert_control_flow_flattening_pe_preserves_native_observables(compiler, runtime, tmp_path, "x86")


def test_control_flow_flattening_pe_x86_64_preserves_native_observables(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    _assert_control_flow_flattening_pe_preserves_native_observables(compiler, runtime, tmp_path, "x86_64")


@pytest.mark.integration
@pytest.mark.parametrize("architecture", ["x86", "x86_64"])
def test_control_flow_flattening_pe_probability_zero_is_full_image_noop(tmp_path: Path, architecture: str) -> None:
    compiler, runtime = _pe_x86_toolchain() if architecture == "x86" else _pe_toolchain()
    binary_path = _build_control_flow_flattening_pe_fixture(compiler, tmp_path, architecture)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"generated PE {architecture} fixture failed: {original!r}")
    original_observables = _pe_execution_observables(original, runtime)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation = ControlFlowFlatteningPass(
            {
                "probability": 0.0,
                "seed": 20261205,
                "min_blocks_required": 3,
                "max_functions_to_flatten": 128,
                "opaque_density": 4,
            }
        )
        result = mutation.apply(binary)
        records = mutation.get_records()
        binary.save()

    expect(result["mutations_applied"] == 0, f"PE {architecture} probability-zero CFF applied mutations: {result!r}")
    expect(not records, f"PE {architecture} probability-zero CFF retained mutation records")
    expect(binary_path.read_bytes() == original_image, f"PE {architecture} probability-zero CFF changed the full image")
    expect(
        _pe_execution_observables(_run_pe(binary_path, runtime), runtime) == original_observables,
        f"PE {architecture} probability-zero CFF changed observables",
    )


@pytest.mark.integration
@pytest.mark.parametrize("architecture", ["x86", "x86_64"])
def test_control_flow_flattening_pe_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, architecture: str
) -> None:
    compiler, runtime = _pe_x86_toolchain() if architecture == "x86" else _pe_toolchain()
    binary_path = _build_control_flow_flattening_pe_fixture(compiler, tmp_path, architecture)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"generated PE {architecture} fixture failed: {original!r}")
    original_observables = _pe_execution_observables(original, runtime)
    attempted: list[tuple[int, int]] = []
    partial_original: bytes | None = None

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        real_write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_original
            current = binary.read_bytes(address, len(data))
            if data == current:
                return real_write_bytes(address, data)
            if not attempted:
                attempted.append((address, len(data)))
                partial_original = current
                expect(len(data) > 1, "fixture did not reach a multi-byte PE CFF write")
                expect(real_write_bytes(address, data[:1]), "could not inject the partial PE CFF write")
                return False
            if (address, len(data)) == attempted[0] and data == partial_original:
                return real_write_bytes(address, data)
            return False

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation = ControlFlowFlatteningPass(
            {
                "probability": 1.0,
                "seed": 20261205,
                "min_blocks_required": 3,
                "max_functions_to_flatten": 128,
                "opaque_density": 4,
            }
        )
        result = mutation.apply(binary)
        records = mutation.get_records()
        binary.save()

    expect(attempted, f"PE {architecture} CFF did not attempt a write")
    expect(result["mutations_applied"] == 0, f"PE {architecture} partial CFF write was counted: {result!r}")
    expect(not records, f"PE {architecture} partial CFF write retained mutation records")
    expect(binary_path.read_bytes() == original_image, f"PE {architecture} partial CFF write changed the full image")
    expect(
        _pe_execution_observables(_run_pe(binary_path, runtime), runtime) == original_observables,
        f"PE {architecture} partial CFF rollback changed observables",
    )


@pytest.mark.integration
@pytest.mark.parametrize("architecture", ["x86", "x86_64"])
def test_control_flow_flattening_pe_validation_rejection_restores_full_image(tmp_path: Path, architecture: str) -> None:
    compiler, runtime = _pe_x86_toolchain() if architecture == "x86" else _pe_toolchain()
    source_path = _build_control_flow_flattening_pe_fixture(compiler, tmp_path, architecture)
    original_image = source_path.read_bytes()
    original = _run_pe(source_path, runtime)
    expect(original.returncode == 0, f"generated PE {architecture} fixture failed: {original!r}")
    original_observables = _pe_execution_observables(original, runtime)
    session = MorphSession(tmp_path / f"pe-{architecture}-cff-validation-rollback")
    working_path = session.start(source_path)
    validation_calls: list[dict[str, Any]] = []
    mutation = ControlFlowFlatteningPass(
        {
            "probability": 1.0,
            "seed": 20261205,
            "min_blocks_required": 3,
            "max_functions_to_flatten": 128,
            "opaque_density": 4,
        }
    )
    mutation.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(working_path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation.apply(binary)
        records = mutation.get_records()
        binary.save()

    expect(validation_calls, f"PE {architecture} CFF did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"PE {architecture} rejected CFF mutation was counted: {result!r}")
    expect(not records, f"PE {architecture} CFF validation rejection retained records")
    expect(working_path.read_bytes() == original_image, f"PE {architecture} CFF validation rejection changed image")
    expect(
        _pe_execution_observables(_run_pe(working_path, runtime), runtime) == original_observables,
        f"PE {architecture} CFF validation rollback changed output",
    )
    expect(session.cleanup(), f"PE {architecture} CFF validation session cleanup failed")


def test_data_flow_mutation_pe_x86_preserves_native_observables(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    source = tmp_path / "data_flow_mutation_x86.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        '  __asm__ volatile("movl %0, %%ecx\\n\\taddl $7, %0" : "+r"(value) : : "ecx", "cc");\n'
        "  return value;\n"
        "}\n"
        'int main(void) { printf("%d\\n", transform(35)); return transform(35) != 42; }\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "data_flow_mutation_x86.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(
        original.returncode == 0 and original.stdout.rstrip(b"\r\n") == b"42",
        f"generated PE x86 data-flow fixture did not run correctly: {original!r}",
    )

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261203}).apply(
            binary
        )
        binary.save()

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0, f"PE x86 data-flow mutation did not apply: {result}")
    expect(result["liveness_analysis_used"] > 0 and result["use_liveness"] is True)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        "PE x86 data-flow mutation changed native execution observables",
    )


def test_pattern_substitution_pe_x86_preserves_native_observables(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    source = tmp_path / "pattern_substitution_x86.c"
    source.write_text(
        "__attribute__((noinline)) int transform(int value) {\n"
        '  __asm__ volatile("andl $0, %0" : "+r"(value) : : "cc");\n'
        "  return value + 42;\n"
        "}\n"
        "int main(void) { return transform(41) != 42; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "pattern_substitution_x86.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, "generated PE x86 fixture did not execute successfully")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = PatternSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 20, "seed": 0}).apply(
            binary
        )
        binary.save()

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0, f"PE x86 pattern substitution did not apply: {result}")
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        mutated.returncode == original.returncode,
        "PE x86 pattern substitution changed native execution result",
    )


@pytest.mark.parametrize(
    ("pass_type", "settings", "body", "return_expression"),
    [
        pytest.param(
            InstructionSubstitutionPass,
            {"probability": 1.0, "force_different": True, "seed": 1337},
            "volatile uint32_t cell = (uint32_t)value; cell = cell * 3U + 2U;",
            "(int)(cell ^ (uint32_t)value)",
            id="instruction-substitution",
        ),
        pytest.param(
            RegisterSubstitutionPass,
            {"probability": 1.0, "seed": 1338},
            '__asm__ volatile("movl %ecx, %ecx");',
            "value + 42",
            id="register-substitution",
        ),
        pytest.param(
            InstructionExpansionPass,
            {"probability": 1.0, "max_expansions_per_function": 1, "seed": 1339},
            '__asm__ volatile("shll $1, %%eax\\n nop\\n" : "+a"(value));',
            "value + 2",
            id="instruction-expansion",
        ),
        pytest.param(
            ConstantUnfoldingPass,
            {"probability": 1.0, "seed": 1340},
            "volatile uint32_t cell = 0U; cell += (uint32_t)value;",
            "(int)cell",
            id="constant-unfolding",
        ),
    ],
)
def test_tier1_pe_x86_pass_preserves_native_observables(
    tmp_path: Path,
    pass_type: Callable[[dict[str, Any]], Any],
    settings: dict[str, Any],
    body: str,
    return_expression: str,
) -> None:
    compiler, runtime = _pe_x86_toolchain()
    source = tmp_path / "tier1_pe_x86.c"
    source.write_text(
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        f"  {body}\n"
        f"  return {return_expression};\n"
        "}\n"
        + (
            "int main(void) { return transform(41) != 83; }\n"
            if pass_type is RegisterSubstitutionPass
            else 'int main(void) { printf("%d\\n", transform(41)); return 0; }\n'
        ),
        encoding="ascii",
    )
    binary_path = tmp_path / "tier1_pe_x86.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, f"generated PE x86 fixture returned {original.returncode}")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = pass_type(settings).apply(binary)

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0, f"{pass_type.__name__} did not apply: {result}")
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect((mutated.returncode, mutated.stdout) == (original.returncode, original.stdout))


def test_instruction_substitution_pe_x86_64_preserves_native_execution(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()

    source = tmp_path / "substitution_sample.c"
    source.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  volatile uint32_t cell = (uint32_t)value;\n"
        "  if ((cell & 1U) != 0U) {\n"
        "    cell = cell * 3U + 2U;\n"
        "  } else {\n"
        "    cell = cell / 2U;\n"
        "  }\n"
        '  __asm__ volatile("mov %%eax, %%eax\\n" : "+a"(value));\n'
        "  return (int)(cell ^ (uint32_t)value);\n"
        "}\n"
        "int main(void) { return transform(41) != 84; }\n"
    )
    binary_path = tmp_path / "substitution_sample.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original_execution = _run_pe(binary_path, runtime)
    expect(original_execution.returncode == 0, "generated PE fixture did not execute successfully")

    handler = PEHandler(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = InstructionSubstitutionPass({"probability": 1.0, "force_different": True, "seed": 1337}).apply(binary)

    expect(result["mutations_applied"] > 0)
    expect(handler.fix_checksum())
    expect(handler.validate_integrity()[0])

    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        mutated_execution.returncode == original_execution.returncode == 0,
        "PE instruction substitution changed the native execution result",
    )


def test_polymorphic_engine_pe_x86_64_preserves_native_execution(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    source = tmp_path / "polymorphic_engine_sample.c"
    source.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  volatile uint32_t cell = (uint32_t)value;\n"
        "  if ((cell & 1U) != 0U) cell = cell * 3U + 2U;\n"
        "  else cell = cell / 2U;\n"
        '  __asm__ volatile("mov %%eax, %%eax\\n" : "+a"(value));\n'
        "  return (int)(cell ^ (uint32_t)value);\n"
        "}\n"
        "int main(void) { return transform(41) != 84; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "polymorphic_engine_sample.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, "generated PE fixture did not execute successfully")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = PolymorphicEnginePass(
            {
                "seed": 20261205,
                "force_different": True,
                "max_iterations": 3,
                "enable_pattern_substitution": False,
                "enable_dead_code": False,
                "enable_reordering": False,
                "enable_flattening": False,
                "enable_virtualization": False,
                "enable_string_obfuscation": False,
            }
        ).apply(binary)

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0, f"PE polymorphic engine made no change: {result!r}")
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        f"PE polymorphic engine changed native execution: {original=}, {mutated=}, {result=}",
    )


def _assert_import_obfuscation_pe_preserves_native_output(
    tmp_path: Path,
    toolchain: Callable[[], tuple[str, str | None]],
) -> None:
    compiler, runtime = toolchain()
    source = tmp_path / "import_obfuscation_sample.c"
    binary_path = tmp_path / "import_obfuscation_sample.exe"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((naked,noinline,used)) void import_code_cave(void) { "
        '__asm__ volatile(".rept 4096\\nnop\\n.endr\\n"); }\n'
        'int main(void) { puts("import-obfuscation"); return 42; }\n',
        encoding="ascii",
    )
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    _run_pe(binary_path, runtime)  # Warm Wine so host diagnostics do not pollute the compared stderr.
    original = _run_pe(binary_path, runtime)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = ImportTableObfuscationPass({"probability": 1.0, "max_imports": 100, "seed": 20261205})
        result = mutation_pass.apply(binary)
        records = [record.to_dict()["metadata"] for record in mutation_pass.get_records()]
        binary.save()

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        any(record.get("import_name") == "puts" for record in records)
        and result["imports_obfuscated"] > 0
        and result["call_sites_patched"] > 0
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr)
        == (42, b"import-obfuscation\r\n", b""),
        f"result={result!r}, records={records!r}, original={original!r}, mutated={mutated!r}",
    )


def _import_obfuscation_pe_fixture(
    tmp_path: Path,
    toolchain: Callable[[], tuple[str, str | None]],
) -> tuple[Path, str | None, subprocess.CompletedProcess[bytes]]:
    compiler, runtime = toolchain()
    source = tmp_path / "import_obfuscation_transaction.c"
    binary_path = tmp_path / "import_obfuscation_transaction.exe"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((naked,noinline,used)) void import_code_cave(void) { "
        '__asm__ volatile(".rept 4096\\nnop\\n.endr\\n"); }\n'
        'int main(void) { puts("import-obfuscation"); return 42; }\n',
        encoding="ascii",
    )
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    _run_pe(binary_path, runtime)  # Warm Wine so host diagnostics do not pollute compared stderr.
    original_execution = _run_pe(binary_path, runtime)
    expect(
        (original_execution.returncode, original_execution.stdout, original_execution.stderr)
        == (42, b"import-obfuscation\r\n", b""),
        f"PE import-obfuscation fixture failed before mutation: {original_execution!r}",
    )
    return binary_path, runtime, original_execution


def _import_obfuscation_pe_transaction_case(
    tmp_path: Path,
    toolchain: Callable[[], tuple[str, str | None]],
    *,
    probability: float,
    inject_partial_write: bool,
    monkeypatch: pytest.MonkeyPatch | None = None,
) -> None:
    binary_path, runtime, original_execution = _import_obfuscation_pe_fixture(tmp_path, toolchain)
    original_image = binary_path.read_bytes()
    injected_call_sites: set[int] = set()
    mutation_pass = ImportTableObfuscationPass({"probability": probability, "max_imports": 100, "seed": 20261205})

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        if inject_partial_write:
            if monkeypatch is None:
                raise AssertionError("failure-injection case needs pytest monkeypatch")
            get_imports = mutation_pass._get_imports
            monkeypatch.setattr(
                mutation_pass,
                "_get_imports",
                lambda analyzed_binary, binary_format: [
                    imported
                    for imported in get_imports(analyzed_binary, binary_format)
                    if imported.get("name") == "puts"
                ],
            )
            write_bytes = binary.write_bytes

            def partial_call_site_write(address: int, data: bytes) -> bool:
                before = binary.read_bytes(address, len(data))
                if (
                    address not in injected_call_sites
                    and len(data) >= _X86_CALL_INSTRUCTION_SIZE
                    and before[:1] == _X86_CALL_OPCODE
                    and data[:1] == _X86_CALL_OPCODE
                    and before != data
                ):
                    injected_call_sites.add(address)
                    expect(write_bytes(address, data[:2]), "could not inject the partial call-site write")
                    return False
                return write_bytes(address, data)

            monkeypatch.setattr(binary, "write_bytes", partial_call_site_write)

        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(not inject_partial_write or injected_call_sites, "the fixture did not exercise a partial call-site write")
    expect(
        result["imports_obfuscated"] == 0 and result["call_sites_patched"] == 0,
        f"partial import transaction was accepted: {result!r}, {injected_call_sites=}",
    )
    expect(not records, "a no-op or rolled-back transaction must not create mutation records")
    expect(binary_path.read_bytes() == original_image, "no-op/failed PE import transaction changed image bytes")
    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        (mutated_execution.returncode, mutated_execution.stdout, mutated_execution.stderr)
        == (original_execution.returncode, original_execution.stdout, original_execution.stderr),
        "no-op/failed PE import transaction changed native execution",
    )


@pytest.mark.parametrize("architecture", ["x86", "x86-64"])
def test_import_obfuscation_pe_probability_zero_is_full_image_noop(architecture: str, tmp_path: Path) -> None:
    toolchain = _pe_x86_toolchain if architecture == "x86" else _pe_toolchain
    _import_obfuscation_pe_transaction_case(tmp_path, toolchain, probability=0.0, inject_partial_write=False)


@pytest.mark.parametrize("architecture", ["x86", "x86-64"])
def test_import_obfuscation_pe_partial_call_write_restores_full_image(
    architecture: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    toolchain = _pe_x86_toolchain if architecture == "x86" else _pe_toolchain
    _import_obfuscation_pe_transaction_case(
        tmp_path, toolchain, probability=1.0, inject_partial_write=True, monkeypatch=monkeypatch
    )


def test_import_obfuscation_pe_x86_64_preserves_native_output(tmp_path: Path) -> None:
    _assert_import_obfuscation_pe_preserves_native_output(tmp_path, _pe_toolchain)


def test_import_obfuscation_pe_x86_preserves_native_output(tmp_path: Path) -> None:
    _assert_import_obfuscation_pe_preserves_native_output(tmp_path, _pe_x86_toolchain)


def test_polymorphic_engine_pe_x86_preserves_native_execution(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    source = tmp_path / "polymorphic_engine_x86_sample.c"
    source.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  volatile uint32_t cell = (uint32_t)value;\n"
        "  if ((cell & 1U) != 0U) cell = cell * 3U + 2U;\n"
        "  else cell = cell / 2U;\n"
        '  __asm__ volatile("mov %%eax, %%eax\\n" : "+a"(value));\n'
        "  return (int)(cell ^ (uint32_t)value);\n"
        "}\n"
        "int main(void) { return transform(41) != 84; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "polymorphic_engine_x86_sample.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original = _run_pe(binary_path, runtime)
    expect(original.returncode == 0, "generated PE x86 fixture did not execute successfully")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        result = PolymorphicEnginePass(
            {
                "seed": 20261205,
                "force_different": True,
                "max_iterations": 3,
                "enable_pattern_substitution": False,
                "enable_dead_code": False,
                "enable_reordering": False,
                "enable_flattening": False,
                "enable_virtualization": False,
                "enable_string_obfuscation": False,
            }
        ).apply(binary)

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0, f"PE x86 polymorphic engine made no change: {result!r}")
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated = _run_pe(binary_path, runtime)
    expect(
        (mutated.returncode, mutated.stdout) == (original.returncode, original.stdout),
        f"PE x86 polymorphic engine changed native execution: {original=}, {mutated=}, {result=}",
    )


def test_register_substitution_pe_x86_64_preserves_native_execution(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="r2morph.mutations.register_substitution_helpers")
    compiler, runtime = _pe_toolchain()

    source = tmp_path / "register_sample.c"
    source.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  volatile uint32_t cell = (uint32_t)value;\n"
        "  if ((cell & 1U) != 0U) {\n"
        "    cell = cell * 3U + 2U;\n"
        "  } else {\n"
        "    cell = cell / 2U;\n"
        "  }\n"
        '  __asm__ volatile("mov %%eax, %%eax\\n" : "+a"(value));\n'
        '  __asm__ volatile("movq $7, %%r10\\n" ::: "r10");\n'
        "  return (int)(cell ^ (uint32_t)value);\n"
        "}\n"
        "int main(void) { return transform(41) != 84; }\n"
    )
    binary_path = tmp_path / "register_sample.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original_execution = _run_pe(binary_path, runtime)
    expect(original_execution.returncode == 0, "generated PE fixture did not execute successfully")

    handler = PEHandler(binary_path)
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = RegisterSubstitutionPass({"probability": 1.0, "seed": 1337}).apply(binary)

    expect(
        result["mutations_applied"] > 0,
        f"PE register substitution made no change: {result!r}; "
        f"candidate_diagnostics={[record.getMessage() for record in caplog.records]!r}",
    )
    expect(handler.fix_checksum())
    expect(handler.validate_integrity()[0])

    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        mutated_execution.returncode == original_execution.returncode == 0,
        "PE register substitution changed the native execution result",
    )


def test_constant_unfolding_pe_x86_64_preserves_native_execution(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()

    source = tmp_path / "constant_unfolding_sample.c"
    source.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  uint32_t cell;\n"
        '  __asm__ volatile("movl $0, %0" : "=r"(cell));\n'
        "  return (int)(cell + (uint32_t)value);\n"
        "}\n"
        "int main(void) { return transform(41) != 41; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "constant_unfolding_sample.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original_execution = _run_pe(binary_path, runtime)
    expect(original_execution.returncode == 0, "generated PE fixture did not execute successfully")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = ConstantUnfoldingPass({"probability": 1.0, "seed": 20260919}).apply(binary)

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0)
    expect(handler.fix_checksum())
    expect(handler.validate_integrity()[0])

    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        mutated_execution.returncode == original_execution.returncode == 0,
        "PE constant unfolding changed the native execution result",
    )


def test_tier1_pass_composition_pe_x86_64_preserves_native_execution(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()

    source = tmp_path / "composition_sample.c"
    source.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) int transform(int value) {\n"
        "  volatile uint32_t cell = (uint32_t)value;\n"
        "  cell = (cell * 3U) ^ 0x55U;\n"
        '  __asm__ volatile("mov %%eax, %%eax\\n" : "+a"(value));\n'
        '  __asm__ volatile("mov %%r10, %%r10\\n" ::: "r10");\n'
        "  uint64_t preserved;\n"
        '  __asm__ volatile("movq %1, %%r10\\n\\t" "movq %%r10, %0" '
        ': "=r"(preserved) : "r"((uint64_t)value) : "r10");\n'
        "  return (int)(cell + (uint32_t)preserved);\n"
        "}\n"
        "int main(void) { return transform(41) == 0; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "composition_sample.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original_execution = _run_pe(binary_path, runtime)
    expect(original_execution.returncode == 0, "generated PE fixture did not execute successfully")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        first_result = NopInsertionPass({"probability": 1.0, "max_nops_per_function": 2, "seed": 1337}).apply(binary)
        binary.save()
        binary.reload()
        binary.analyze("aaa")
        second_result = RegisterSubstitutionPass({"probability": 1.0, "seed": 1338}).apply(binary)

    handler = PEHandler(binary_path)
    expect(handler.fix_checksum())
    expect(handler.validate_integrity()[0])
    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        first_result["mutations_applied"] > 0
        and second_result["mutations_applied"] > 0
        and mutated_execution.returncode == original_execution.returncode == 0,
        f"PE Tier 1 composition changed the native execution result: "
        f"first={first_result!r}, second={second_result!r}, "
        f"original_returncode={original_execution.returncode}, "
        f"mutated_returncode={mutated_execution.returncode}",
    )


def test_instruction_substitution_pe_fixture_preserves_windows_exit_code(tmp_path: Path) -> None:
    if platform.system() != "Windows":
        pytest.skip("native PE fixture execution requires Windows")

    source = Path("fixtures/dataset/pe_mutation_x86_64.exe")
    target = tmp_path / "pe_fixture_substituted.exe"
    shutil.copy2(source, target)
    original_execution = run_command([target], timeout=30)

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        result = InstructionSubstitutionPass({"probability": 1.0, "force_different": True, "seed": 1337}).apply(binary)

    handler = PEHandler(target)
    expect(result["mutations_applied"] > 0)
    expect(handler.fix_checksum())
    expect(handler.validate_integrity()[0])
    mutated_execution = run_command([target], timeout=30)
    expect(
        mutated_execution.returncode == original_execution.returncode,
        "PE instruction substitution changed the native Windows result",
    )


def test_instruction_expansion_pe_x86_64_preserves_native_execution(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    source = tmp_path / "expansion_sample.c"
    source.write_text(
        "__attribute__((noinline)) int transform(int value) {\n"
        '  __asm__ volatile("shl $1, %%eax" : "+a"(value));\n'
        "  return value + 2;\n"
        "}\n"
        "int main(void) { return transform(20) == 42 ? 0 : 1; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "expansion_sample.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original_execution = _run_pe(binary_path, runtime)
    expect(original_execution.returncode == 0, "generated PE fixture did not execute successfully")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = InstructionExpansionPass(
            {"probability": 1.0, "max_expansions_per_function": 1, "seed": 20260923}
        ).apply(binary)

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0)
    expect(handler.fix_checksum())
    expect(handler.validate_integrity()[0])

    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        mutated_execution.returncode == original_execution.returncode == 0,
        "PE instruction expansion changed the native execution result",
    )


def test_string_obfuscation_pe_x86_64_preserves_native_execution(tmp_path: Path) -> None:
    compiler, runtime = _pe_toolchain()
    source = tmp_path / "string_sample.c"
    source.write_text(
        '__attribute__((used)) static const char unreferenced_evidence_string[] = "platform-string-evidence";\n'
        "__attribute__((noinline)) int transform(int value) { return value + 1; }\n"
        "int main(void) { return transform(41) == 42 ? 0 : 1; }\n",
        encoding="ascii",
    )
    binary_path = tmp_path / "string_sample.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original_execution = _run_pe(binary_path, runtime)
    expect(original_execution.returncode == 0, "generated PE fixture did not execute successfully")

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = StringObfuscationPass({"probability": 1.0, "encoding": "xor", "max_strings_per_section": 1}).apply(
            binary
        )

    handler = PEHandler(binary_path)
    expect(result["mutations_applied"] > 0)
    expect(handler.fix_checksum())
    expect(handler.validate_integrity()[0])
    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        mutated_execution.returncode == original_execution.returncode == 0,
        "PE string obfuscation changed the native execution result",
    )


def test_string_obfuscation_pe_x86_preserves_native_execution(tmp_path: Path) -> None:
    compiler, runtime = _pe_x86_toolchain()
    source = tmp_path / "string_sample_x86.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((used)) static const unsigned char layout_padding[256] = {1};\n"
        '__attribute__((used)) static const char evidence[] = "pe-x86-string-evidence";\n'
        "__attribute__((noinline)) int transform(int value) { return value + 1; }\n"
        'int main(void) { puts("pe-x86-runtime-evidence"); return transform(41) == 42 ? 0 : 1; }\n',
        encoding="ascii",
    )
    binary_path = tmp_path / "string_sample_x86.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    original_execution = _run_pe(binary_path, runtime)
    original_bytes = binary_path.read_bytes()
    expect(
        original_execution.returncode == 0 and original_execution.stdout.rstrip(b"\r\n") == b"pe-x86-runtime-evidence",
        f"generated PE x86 fixture had unexpected observables: "
        f"{(original_execution.returncode, original_execution.stdout)!r}",
    )

    obfuscator = StringObfuscationPass(
        {"probability": 1.0, "encoding": "rot13", "max_strings_per_section": 100, "seed": 1337}
    )
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        result = obfuscator.apply(binary)

    handler = PEHandler(binary_path)
    mutated_bytes = binary_path.read_bytes()
    expect(result["mutations_applied"] > 0)
    expect(b"pe-x86-string-evidence" in original_bytes)
    expect(b"pe-x86-string-evidence" not in mutated_bytes)
    expect(b"pe-x86-runtime-evidence" in mutated_bytes)
    expect(handler.fix_checksum() and handler.validate_integrity()[0])
    mutated_execution = _run_pe(binary_path, runtime)
    expect(
        (mutated_execution.returncode, mutated_execution.stdout)
        == (original_execution.returncode, original_execution.stdout),
        f"PE x86 string obfuscation changed native observables: "
        f"original={(original_execution.returncode, original_execution.stdout)!r}, "
        f"mutated={(mutated_execution.returncode, mutated_execution.stdout)!r}",
    )


def _build_pe_string_obfuscation_fixture(tmp_path: Path, architecture: str) -> tuple[Path, str | None]:
    compiler, runtime = _pe_toolchain() if architecture == "x86-64" else _pe_x86_toolchain()
    source = tmp_path / f"string_obfuscation_{architecture.replace('-', '_')}.c"
    if architecture == "x86-64":
        source.write_text(
            '__attribute__((used)) static const char unreferenced_evidence_string[] = "platform-string-evidence";\n'
            "__attribute__((noinline)) int transform(int value) { return value + 1; }\n"
            "int main(void) { return transform(41) == 42 ? 0 : 1; }\n",
            encoding="ascii",
        )
        binary_path = tmp_path / "string_obfuscation_x86_64.exe"
    else:
        source.write_text(
            "#include <stdio.h>\n"
            "__attribute__((used)) static const unsigned char layout_padding[256] = {1};\n"
            '__attribute__((used)) static const char evidence[] = "pe-x86-string-evidence";\n'
            "__attribute__((noinline)) int transform(int value) { return value + 1; }\n"
            'int main(void) { puts("pe-x86-runtime-evidence"); return transform(41) == 42 ? 0 : 1; }\n',
            encoding="ascii",
        )
        binary_path = tmp_path / "string_obfuscation_x86.exe"
    run_command([compiler, "-O0", "-fno-inline", "-o", str(binary_path), str(source)], check=True)
    return binary_path, runtime


def _pe_string_obfuscation_settings(architecture: str, probability: float = 1.0) -> dict[str, Any]:
    return {
        "probability": probability,
        "encoding": "xor" if architecture == "x86-64" else "rot13",
        "max_strings_per_section": 1 if architecture == "x86-64" else 100,
        "seed": 1337,
    }


@pytest.mark.parametrize("architecture", ("x86", "x86-64"), ids=("x86", "x86_64"))
def test_string_obfuscation_pe_probability_zero_preserves_full_image(tmp_path: Path, architecture: str) -> None:
    binary_path, runtime = _build_pe_string_obfuscation_fixture(tmp_path, architecture)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = StringObfuscationPass(_pe_string_obfuscation_settings(architecture, probability=0.0))
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = _run_pe(binary_path, runtime)
    expect(result["mutations_applied"] == 0, f"PE {architecture} string probability=0 mutated: {result!r}")
    expect(not mutation_pass.get_records(), f"PE {architecture} string probability=0 retained records")
    expect(binary_path.read_bytes() == original_image, f"PE {architecture} string probability=0 changed the image")
    expect(
        _pe_execution_observables(mutated, runtime) == _pe_execution_observables(original, runtime),
        f"PE {architecture} string probability=0 changed native observables",
    )


@pytest.mark.parametrize("architecture", ("x86", "x86-64"), ids=("x86", "x86_64"))
def test_string_obfuscation_pe_partial_write_restores_full_image(
    tmp_path: Path, architecture: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary_path, runtime = _build_pe_string_obfuscation_fixture(tmp_path, architecture)
    original_image = binary_path.read_bytes()
    original = _run_pe(binary_path, runtime)
    attempted: set[tuple[int, int]] = set()

    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            key = (address, len(data))
            if address not in {entry[0] for entry in attempted} and data:
                attempted.add(key)
                expect(write_bytes(address, data[: max(1, len(data) // 2)]))
                return False
            return bool(write_bytes(address, data))

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = StringObfuscationPass(_pe_string_obfuscation_settings(architecture))
        result = mutation_pass.apply(binary)
        binary.save()

    mutated = _run_pe(binary_path, runtime)
    expect(attempted, f"PE {architecture} string pass did not attempt a write")
    expect(result["mutations_applied"] == 0, f"partial PE {architecture} string write was counted: {result!r}")
    expect(not mutation_pass.get_records(), f"partial PE {architecture} string write retained records")
    expect(binary_path.read_bytes() == original_image, f"partial PE {architecture} string write changed the image")
    expect(
        _pe_execution_observables(mutated, runtime) == _pe_execution_observables(original, runtime),
        f"partial PE {architecture} string write changed native observables",
    )


@pytest.mark.parametrize("architecture", ("x86", "x86-64"), ids=("x86", "x86_64"))
def test_string_obfuscation_pe_validation_rejection_restores_full_image(tmp_path: Path, architecture: str) -> None:
    original_path, runtime = _build_pe_string_obfuscation_fixture(tmp_path, architecture)
    original_image = original_path.read_bytes()
    original = _run_pe(original_path, runtime)
    session = MorphSession(tmp_path / f"pe-{architecture}-string-obfuscation-validation-rollback")
    working_path = session.start(original_path)
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = StringObfuscationPass(_pe_string_obfuscation_settings(architecture))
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

    rejected = _run_pe(working_path, runtime)
    expect(result["mutations_applied"] == 0, f"rejected PE {architecture} string mutation was counted: {result!r}")
    expect(validation_calls, f"PE {architecture} string mutation did not reach validation")
    expect(not mutation_pass.get_records(), f"rejected PE {architecture} string mutation retained records")
    expect(working_path.read_bytes() == original_image, f"rejected PE {architecture} string mutation changed image")
    expect(
        _pe_execution_observables(rejected, runtime) == _pe_execution_observables(original, runtime),
        f"rejected PE {architecture} string mutation changed native observables",
    )
    expect(session.cleanup(), f"PE {architecture} string rollback session cleanup failed")
