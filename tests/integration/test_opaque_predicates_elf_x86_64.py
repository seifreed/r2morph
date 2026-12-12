"""Native Linux evidence for out-of-line ELF x86-64 opaque predicates."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from capstone import CS_ARCH_X86, CS_MODE_64, Cs

from r2morph.analysis.cfg import CFGBuilder
from r2morph.analysis.dataflow_models import Register
from r2morph.analysis.flag_effects import FLAGS_RESOURCE_NAME, FLAGS_RESOURCE_SIZE
from r2morph.analysis.liveness import LivenessAnalysis
from r2morph.core.binary import Binary
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "opaque_predicates_elf_x86_64.S"
_SUCCESS = b"opaque-predicate-ok\n"
_EXPECTED_MACHINE = "AMD x86-64 architecture"
_X86_64_BITS = 64
_EXPECTED_PREDICATE_INSTRUCTION_COUNT = 3


def _require_linux_x86_64() -> str:
    if not (platform.system() == "Linux" and platform.machine().lower() in {"x86_64", "amd64"}):
        pytest.skip("native opaque-predicate execution requires Linux x86-64")
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        pytest.skip("an x86-64 Linux C toolchain is required to build the fixture")
    return compiler


def _build_fixture(tmp_path: Path, compiler: str) -> Path:
    executable = tmp_path / "opaque_predicates_elf_x86_64"
    run_command(
        [compiler, "-nostdlib", "-no-pie", "-Wl,-e,_start", str(_FIXTURE), "-o", str(executable)],
        check=True,
        capture_output=True,
        text=True,
    )
    executable.chmod(0o700)
    return executable


def _run(executable: Path):
    return run_command([str(executable)], check=False, capture_output=True, text=False)


@pytest.mark.integration
def test_elf_x86_64_opaque_predicate_mutation_preserves_native_observables(tmp_path: Path) -> None:
    compiler = _require_linux_x86_64()
    executable = _build_fixture(tmp_path, compiler)
    before = _run(executable)
    expect(before.returncode == 0 and before.stdout == _SUCCESS and before.stderr == b"")

    with Binary(executable, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        target_function = next(function for function in binary.get_functions() if function.get("name") == "sym.target")
        blocks = binary.r2.cmdj(f"afbj @ 0x{target_function['addr']:x}") or []
        cfg = CFGBuilder(binary).build_cfg(target_function["addr"])
        liveness = LivenessAnalysis(cfg, abi="sysv_amd64")
        liveness.compute()
        mutation_pass = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 1.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
        record_address = records[0]["start_address"]
        expect(record_address in {block["addr"] for block in blocks})
        expect(not liveness.is_live_at(Register("r11", _X86_64_BITS), record_address))
        expect(not liveness.is_live_at(Register(FLAGS_RESOURCE_NAME, FLAGS_RESOURCE_SIZE), record_address))
        cave_address = records[0]["metadata"]["cave_address"]
        cave_instructions = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(binary.read_bytes(cave_address, 64), cave_address))
        expect(
            len(cave_instructions) >= _EXPECTED_PREDICATE_INSTRUCTION_COUNT
            and cave_instructions[0].mnemonic == "xor"
            and cave_instructions[0].op_str == "r11d, r11d"
            and cave_instructions[1].mnemonic == "test"
            and cave_instructions[1].op_str == "r11d, r11d"
            and cave_instructions[2].mnemonic in {"je", "jne"},
            f"unexpected predicate bytes: {cave_instructions[:5]!r}",
        )
        binary.save()

    after = _run(executable)
    expect(
        architecture.get("format") == "ELF64"
        and architecture.get("bits") == _X86_64_BITS
        and architecture.get("machine") == _EXPECTED_MACHINE
    )
    expect(result["mutations_applied"] == 1 and len(records) == 1, {"result": result, "records": records})
    expect(records[0]["mutation_kind"] == "opaque_predicate")
    expect(records[0]["function_address"] == target_function["addr"], records[0])
    expect(after.returncode == before.returncode and after.stdout == before.stdout and after.stderr == before.stderr)


@pytest.mark.integration
def test_elf_x86_64_opaque_predicate_validation_rejection_restores_native_binary(tmp_path: Path) -> None:
    compiler = _require_linux_x86_64()
    executable = _build_fixture(tmp_path, compiler)
    original_bytes = executable.read_bytes()
    before = _run(executable)
    expect(before.returncode == 0 and before.stdout == _SUCCESS and before.stderr == b"")

    with Binary(executable, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 1.0, "seed": 20261206})
        validation_calls: list[dict] = []

        def reject_mutation(_binary, record):
            validation_calls.append(record)
            return SimpleNamespace(passed=False)

        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=reject_mutation,
        )
        result = mutation_pass.apply(binary)
        expect(len(validation_calls) == 1, "the native mutation must reach rejecting validation")
        expect(result["mutations_applied"] == 0)
        expect(mutation_pass.get_records() == [])
        binary.save()

    after = _run(executable)
    expect(executable.read_bytes() == original_bytes, "validation rejection must restore cave and entry bytes")
    expect((after.returncode, after.stdout, after.stderr) == (before.returncode, before.stdout, before.stderr))


@pytest.mark.integration
def test_elf_x86_64_opaque_predicate_leaves_binary_unchanged_without_cave(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compiler = _require_linux_x86_64()
    executable = _build_fixture(tmp_path, compiler)
    before = executable.read_bytes()
    attempted_sizes: list[int] = []

    def no_cave(_injector, code_size: int, require_executable: bool = True) -> None:
        attempted_sizes.append(code_size)

    monkeypatch.setattr("r2morph.mutations.opaque_predicates.CodeCaveInjector.find_cave_for_code", no_cave)
    with Binary(executable, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 1.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records())
    expect(attempted_sizes, "the fixture must reach executable cave allocation")
    expect(executable.read_bytes() == before, "failed cave allocation must not write either the entry or cave")


@pytest.mark.integration
def test_elf_x86_64_opaque_predicate_rejects_interior_xrefs_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compiler = _require_linux_x86_64()
    executable = _build_fixture(tmp_path, compiler)
    original = executable.read_bytes()

    with Binary(executable, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "sym.target")
        blocks = binary.r2.cmdj(f"afbj @ 0x{function['addr']:x}") or []
        expect(len(blocks) > 1, "the fixture must contain a candidate basic block")
        binary.get_functions = lambda: [function]
        interior_targets = {block["addr"] + offset for block in blocks for offset in range(1, block["size"])}
        cmdj = binary.r2.cmdj

        def add_interior_xref(command: str):
            if command.startswith("axtj @ ") and int(command.removeprefix("axtj @ "), 16) in interior_targets:
                return [{"from": function["addr"]}]
            return cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", add_interior_xref)
        mutation_pass = OpaquePredicatePass({"max_predicates_per_function": 1, "probability": 1.0, "seed": 20261206})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and not mutation_pass.get_records())
    expect(executable.read_bytes() == original, "an interior branch target must prevent mutation")
