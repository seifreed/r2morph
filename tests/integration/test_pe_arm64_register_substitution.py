"""Verify bounded PE ARM64 register substitution preview behavior."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.register_substitution import RegisterSubstitutionPass
from r2morph.platform.pe_handler import PEHandler
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_string_obfuscation.exe"
_FIXTURE_SHA256 = "cda9907103821bcb204e76660517d0511176c5241d2a2198f78b9ba1342e85cc"
_ALTERNATE_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_dead_code.exe"
_ALTERNATE_FIXTURE_SHA256 = "45845673b9f5948083f3853b2e5e606e77dfc709e611d18721a74dba6db680db"
_ARM64_BITS = 64
_EXPECTED_EXIT_CODE = 42
_PAGE_SIZE = 0x1000
_INPUT_REGISTERS = (
    (0, 0),
    (0xFFFFFFFFFFFFFFFF, 0x8000000000000001),
    (0x12345678, 0x7FFFFFFF),
)
_FIXTURE_CASES = (
    (_FIXTURE, _FIXTURE_SHA256, "mov w3, w3", "mov w11, w11"),
    (_ALTERNATE_FIXTURE, _ALTERNATE_FIXTURE_SHA256, "mov w5, w5", "mov w11, w11"),
)


def _emulate_entry_function(code: bytes, address: int, state_index: int, nzcv: int) -> tuple[Any, ...]:
    """Compare caller-visible ARM64 function state across input and flag states.

    X0 is the return value; X18 and X19-X29 are preserved registers on the
    target ABI. X1-X17 are caller-saved and may differ after substitution.
    """
    page = address & ~(_PAGE_SIZE - 1)
    stop = page + 3 * _PAGE_SIZE
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    stack_start = page + 2 * _PAGE_SIZE + 0x700
    stack_before = bytes((index * 17 + state_index) & 0xFF for index in range(64))
    emulator.mem_write(stack_start, stack_before)
    for index in range(31):
        value = (0x1020304050607080 + index * 0x111111111111111) ^ (state_index << 48)
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), value)
    x3, x12 = _INPUT_REGISTERS[state_index]
    emulator.reg_write(arm64_const.UC_ARM64_REG_X3, x3)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X12, x12)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE + 0x800)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0x01000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0x00000008)
    for index in range(32):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), (1 << (index % 127)) | index)

    emulator.emu_start(address, stop, count=32)
    result = (
        emulator.reg_read(arm64_const.UC_ARM64_REG_X0),
        emulator.reg_read(arm64_const.UC_ARM64_REG_X18),
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(19, 30)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_X30),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPCR),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPSR),
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{index}")) for index in range(32)),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )
    return result


def _function_state_matrix(binary_path: Path) -> tuple[tuple[Any, ...], ...]:
    with Binary(binary_path) as binary:
        binary.analyze("aa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function.get("addr", function.get("offset", 0)))
        code = binary.read_bytes(address, int(function["size"]))
    return tuple(
        _emulate_entry_function(code, address, state_index, nzcv)
        for state_index in range(len(_INPUT_REGISTERS))
        for nzcv in range(16)
    )


def _assert_optional_native_execution_parity(original_path: Path, candidate_path: Path) -> dict[str, Any] | None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        return None

    runner_architecture = os.environ.get("R2MORPH_RUNNER_ARCH", "")
    expect(platform.system() == "Windows" and runner_architecture == "ARM64")
    original = subprocess.run([str(original_path)], capture_output=True, timeout=10, check=False)  # noqa: S603
    candidate = subprocess.run([str(candidate_path)], capture_output=True, timeout=10, check=False)  # noqa: S603
    original_observables = (original.returncode, original.stdout, original.stderr)
    candidate_observables = (candidate.returncode, candidate.stdout, candidate.stderr)
    expect(
        original.returncode == candidate.returncode == _EXPECTED_EXIT_CODE
        and original_observables == candidate_observables,
        {
            "original_path": original_path.name,
            "candidate_path": candidate_path.name,
            "original_observables": original_observables,
            "candidate_observables": candidate_observables,
        },
    )
    return {"original": original_observables, "candidate": candidate_observables}


@pytest.mark.integration
def test_pe_arm64_register_substitution_mutates_code_and_preserves_image_structure(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        function_address = int(function.get("addr", function.get("offset", 0)))
        function_size = int(function["size"])
        original_function = binary.read_bytes(function_address, function_size)
        before_states = [
            _emulate_entry_function(original_function, function_address, state_index, nzcv)
            for state_index in range(len(_INPUT_REGISTERS))
            for nzcv in range(16)
        ]
        mutation_pass = RegisterSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        mutation = records[0] if records else None
        mutated_function = binary.read_bytes(function_address, function_size)
        after_states = [
            _emulate_entry_function(mutated_function, function_address, state_index, nzcv)
            for state_index in range(len(_INPUT_REGISTERS))
            for nzcv in range(16)
        ]

    mutated = target.read_bytes()
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()
        persisted_mutation = (
            reopened.read_bytes(mutation.start_address, len(bytes.fromhex(mutation.mutated_bytes)))
            if mutation is not None
            else b""
        )

    text_start = text["paddr"]
    text_end = text_start + text["size"]
    checks = {
        "fixture digest": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "PE ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "one register mutation applied": result["mutations_applied"] == 1,
        "code changed": original[text_start:text_end] != mutated[text_start:text_end],
        "header and file size preserved": original[:text_start] == mutated[:text_start]
        and len(original) == len(mutated),
        "data string preserved": b"pe-arm64-string-evidence\0" in mutated,
        "PE remains parseable": reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
        "caller-saved register rewritten": mutation is not None
        and mutation.original_disasm == "mov w3, w3"
        and mutation.mutated_disasm == "mov w11, w11",
        "rewritten bytes persisted": mutation is not None and persisted_mutation.hex() == mutation.mutated_bytes,
        "ABI-visible state preserved for 48 register/flag states": before_states == after_states,
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_arm64_register_substitution_probability_zero_is_byte_noop(tmp_path: Path) -> None:
    for fixture, fixture_sha256, _original_form, _mutated_form in _FIXTURE_CASES:
        expect(hashlib.sha256(fixture.read_bytes()).hexdigest() == fixture_sha256)
        target = tmp_path / fixture.name
        shutil.copyfile(fixture, target)
        original = target.read_bytes()

        with Binary(target, writable=True) as binary:
            binary.analyze("aa")
            mutation_pass = RegisterSubstitutionPass({"probability": 0.0, "max_substitutions_per_function": 1})
            result = mutation_pass.apply(binary)
            expect(result["mutations_applied"] == 0, f"probability=0 applied a mutation: {result!r}")
            expect(not mutation_pass.get_records(), "probability=0 retained mutation records")

        expect(target.read_bytes() == original, f"probability=0 changed the PE image: {fixture.name}")
        _assert_optional_native_execution_parity(fixture, target)


@pytest.mark.integration
def test_pe_arm64_register_substitution_skips_functions_with_calls() -> None:
    class CallContainingPE:
        def is_analyzed(self) -> bool:
            return True

        def get_arch_info(self) -> dict[str, Any]:
            return {"arch": "arm", "bits": 64, "format": "PE32+"}

        def get_sections(self) -> list[dict[str, Any]]:
            return [{"vaddr": 0x1000, "size": 8, "perm": "r-x"}]

        def get_functions(self) -> list[dict[str, Any]]:
            return [{"addr": 0x1000, "size": 8, "name": "call_containing"}]

        def get_function_disasm(self, _address: int) -> list[dict[str, Any]]:
            return [
                {"addr": 0x1000, "size": 4, "disasm": "mov w3, w3"},
                {"addr": 0x1004, "size": 4, "disasm": "bl 0x2000"},
            ]

    mutation_pass = RegisterSubstitutionPass({"probability": 1.0, "max_substitutions_per_function": 1})
    result = mutation_pass.apply(CallContainingPE())

    expect(result["mutations_applied"] == 0, f"call-containing function was mutated: {result!r}")
    expect(not mutation_pass.get_records(), "unsafe call-containing function retained mutation records")


@pytest.mark.integration
def test_pe_arm64_register_substitution_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    for fixture, fixture_sha256, _original_form, _mutated_form in _FIXTURE_CASES:
        expect(hashlib.sha256(fixture.read_bytes()).hexdigest() == fixture_sha256)
        target = tmp_path / fixture.name
        original = fixture.read_bytes()
        shutil.copyfile(fixture, target)
        session = MorphSession(tmp_path / f"register-substitution-rollback-{fixture.stem}")
        working_path = session.start(target)
        validation_calls: list[dict[str, Any]] = []
        mutation_pass = RegisterSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record, calls=validation_calls: calls.append(record)
                or SimpleNamespace(passed=False),
            ),
            session=session,
            checkpoint_per_mutation=True,
        )

        with Binary(working_path, writable=True) as binary:
            binary.analyze("aa")
            result = mutation_pass.apply(binary)

        rejected = working_path.read_bytes()
        expect(
            result["mutations_applied"] == 0 and len(validation_calls) == 1,
            f"rejected mutation was not validated exactly once or was counted: {fixture.name}: {result!r}",
        )
        expect(not mutation_pass.get_records(), f"validation rejection retained records: {fixture.name}")
        expect(rejected == original, f"validation rejection failed to restore complete image: {fixture.name}")
        _assert_optional_native_execution_parity(fixture, working_path)
        expect(session.cleanup(), f"register-substitution session cleanup failed: {fixture.name}")


@pytest.mark.integration
def test_pe_arm64_register_substitution_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    original_image = _FIXTURE.read_bytes()
    shutil.copyfile(_FIXTURE, target)
    partial_writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        write_bytes = binary.write_bytes

        def partial_write_once(address: int, data: bytes) -> bool:
            before = binary.read_bytes(address, len(data))
            if not partial_writes and data != before:
                first_changed_byte = next(
                    index for index, (old, new) in enumerate(zip(before, data, strict=True)) if old != new
                )
                prefix_length = first_changed_byte + 1
                expect(
                    prefix_length < len(data),
                    f"partial-write fixture must change before the final byte: {data.hex()} vs {before.hex()}",
                )
                expect(
                    write_bytes(address, data[:prefix_length]),
                    "could not inject the partial ARM64 instruction write",
                )
                expect(
                    binary.read_bytes(address, prefix_length) == data[:prefix_length],
                    "injected partial write did not persist its changed prefix",
                )
                partial_writes.append((address, bytes(data)))
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write_once)
        mutation_pass = RegisterSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()
        binary.save()

    expect(bool(partial_writes), "register substitution did not reach the injected partial instruction write")
    expect(result["mutations_applied"] == 0, f"partial ARM64 register write was counted: {result!r}")
    expect(not records, "partial ARM64 register write retained mutation records")
    expect(target.read_bytes() == original_image, "partial ARM64 register write did not restore the full PE image")
    _assert_optional_native_execution_parity(_FIXTURE, target)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("fixture", "fixture_sha256", "expected_original_form", "expected_mutated_form"),
    [pytest.param(*fixture_case, id=fixture_case[0].stem) for fixture_case in _FIXTURE_CASES],
)
def test_pe_arm64_register_substitution_preserves_native_exit_code(
    tmp_path: Path,
    fixture: Path,
    fixture_sha256: str,
    expected_original_form: str,
    expected_mutated_form: str,
) -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")

    runner_architecture = os.environ.get("R2MORPH_RUNNER_ARCH", "")
    expect(platform.system() == "Windows" and runner_architecture == "ARM64")
    expect(hashlib.sha256(fixture.read_bytes()).hexdigest() == fixture_sha256)
    target = tmp_path / fixture.name
    original = subprocess.run([str(fixture)], capture_output=True, timeout=10, check=False)  # noqa: S603
    original_states = _function_state_matrix(fixture)
    shutil.copyfile(fixture, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        mutation_pass = RegisterSubstitutionPass(
            {"probability": 1.0, "max_substitutions_per_function": 1, "seed": 1337}
        )
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    handler = PEHandler(target)
    expect(
        handler.fix_checksum() and handler.validate_integrity()[0], f"mutated PE integrity check failed: {fixture.name}"
    )
    mutated_states = _function_state_matrix(target)
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603
    outcome = {
        "fixture": fixture.name,
        "mutations_applied": result["mutations_applied"],
        "record_count": len(records),
        "original_form": records[0].original_disasm if records else None,
        "mutated_form": records[0].mutated_disasm if records else None,
        "original_exit_code": original.returncode,
        "mutated_exit_code": mutated.returncode,
        "stdout_matches": original.stdout == mutated.stdout,
        "stderr_matches": original.stderr == mutated.stderr,
        "caller_state_and_nzcv_match_for_48_cases": original_states == mutated_states,
    }
    expect(
        outcome["mutations_applied"] == 1
        and outcome["record_count"] == 1
        and outcome["original_form"] == expected_original_form
        and outcome["mutated_form"] == expected_mutated_form
        and original.returncode == mutated.returncode == _EXPECTED_EXIT_CODE
        and original.stdout == mutated.stdout
        and original.stderr == mutated.stderr
        and original_states == mutated_states,
        outcome,
    )
