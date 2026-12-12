"""Native Linux regressions for x86-64 add/sub constant unfolding."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.constant_unfolding import ConstantUnfoldingPass
from tests.utils.assertions import expect
from tests.utils.platform_binaries import supports_native_elf_x86_64
from tests.utils.process import run_command

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
_ADD_SUB_FIXTURE = _FIXTURES / "constant_unfold_add_sub_elf_x86_64.S"
_FLAGS_LIVE_FIXTURE = _FIXTURES / "constant_unfold_add_flags_live_elf_x86_64.S"
_EXPECTED_EXIT_CODE = 42
_EXPECTED_ADD_SUB_OUTPUT = "constant-unfold-add-sub-ok\n"
_EXPECTED_FLAGS_LIVE_OUTPUT = "constant-unfold-flags-live-ok\n"
_EXPECTED_UNFOLDED_INSTRUCTIONS = 2
_EXPECTED_MINIMUM_MUTATIONS = 2
_SEED = 20261212


def _compile_fixture(source: Path, target: Path) -> None:
    compiler = shutil.which("gcc")
    if compiler is None:
        raise RuntimeError("gcc is required for native ELF x86-64 ConstantUnfolding tests")
    run_command(
        [
            compiler,
            "-nostdlib",
            "-static",
            "-Wl,-e,_start",
            "-Wl,--build-id=none",
            "-o",
            target,
            source,
        ],
        check=True,
        text=True,
        timeout=30,
    )
    target.chmod(0o755)


def _function_address(binary: Binary, suffix: str) -> int:
    matches = [
        int(function["addr"]) for function in binary.get_functions() if str(function.get("name", "")).endswith(suffix)
    ]
    expect(len(matches) == 1, f"expected one function ending in {suffix!r}, found {matches!r}")
    return matches[0]


@pytest.mark.integration
def test_elf_x86_64_constant_unfolding_add_and_sub_preserve_native_observables(tmp_path: Path) -> None:
    if not supports_native_elf_x86_64():
        pytest.skip("native ELF x86-64 execution requires a Linux x86-64 runner")

    target = tmp_path / "constant_unfold_add_sub"
    _compile_fixture(_ADD_SUB_FIXTURE, target)
    original = run_command([target], text=True, timeout=30)

    with Binary(target, writable=True) as binary:
        binary.analyze()
        add_address = _function_address(binary, "add_case")
        sub_address = _function_address(binary, "sub_case")
        original_add = binary.read_bytes(add_address, 6)
        original_sub = binary.read_bytes(sub_address, 6)
        mutation_pass = ConstantUnfoldingPass(
            {
                "probability": 1.0,
                "max_unfolds_per_function": 1,
                "max_sequence_length": 255,
                "seed": _SEED,
            }
        )
        result = mutation_pass.apply(binary)
        mutated_add = binary.read_bytes(add_address, 6)
        mutated_sub = binary.read_bytes(sub_address, 6)
        records = mutation_pass.get_records()

    mutated = run_command([target], text=True, timeout=30)
    target_records = {record.function_address: record for record in records}
    checks = {
        "both target functions were rewritten": mutated_add != original_add and mutated_sub != original_sub,
        "mutation records identify the rewritten instructions": all(
            address in target_records
            and target_records[address].metadata["affected_instruction_mnemonics"]
            == ["add" if address == add_address else "sub"]
            for address in (add_address, sub_address)
        ),
        "rewrites used two-instruction add/sub decompositions": all(
            address in target_records
            and target_records[address].metadata["unfolded_instructions"] == _EXPECTED_UNFOLDED_INSTRUCTIONS
            for address in (add_address, sub_address)
        ),
        "original runtime observable": (original.returncode, original.stdout, original.stderr)
        == (_EXPECTED_EXIT_CODE, _EXPECTED_ADD_SUB_OUTPUT, ""),
        "mutated runtime observables match": (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr),
        "pass reports both required mutations": result["mutations_applied"] >= _EXPECTED_MINIMUM_MUTATIONS,
    }
    expect(all(checks.values()), {"checks": checks, "result": result})


@pytest.mark.integration
def test_elf_x86_64_constant_unfolding_rejects_flag_live_add_without_writing(tmp_path: Path) -> None:
    if not supports_native_elf_x86_64():
        pytest.skip("native ELF x86-64 execution requires a Linux x86-64 runner")

    target = tmp_path / "constant_unfold_flags_live"
    _compile_fixture(_FLAGS_LIVE_FIXTURE, target)
    original = run_command([target], text=True, timeout=30)

    with Binary(target, writable=True) as binary:
        binary.analyze()
        function_address = _function_address(binary, "add_flags_live_case")
        function = next(function for function in binary.get_functions() if int(function["addr"]) == function_address)
        original_function = binary.read_bytes(function_address, int(function["size"]))
        mutation_pass = ConstantUnfoldingPass(
            {
                "probability": 1.0,
                "max_unfolds_per_function": 1,
                "max_sequence_length": 255,
                "seed": _SEED,
            }
        )
        mutation_pass.apply(binary)
        mutated_function = binary.read_bytes(function_address, int(function["size"]))
        target_records = [
            record for record in mutation_pass.get_records() if record.function_address == function_address
        ]

    mutated = run_command([target], text=True, timeout=30)
    expect(
        original_function == mutated_function
        and not target_records
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (_EXPECTED_EXIT_CODE, _EXPECTED_FLAGS_LIVE_OUTPUT, ""),
        "flag-live add was rewritten or changed native behavior: "
        f"{original.returncode, original.stdout, original.stderr!r}; "
        f"{mutated.returncode, mutated.stdout, mutated.stderr!r}; {target_records=}",
    )
