"""QEMU/Linux evidence for the exact A32 MOV-zero to EOR-zero profile."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations import instruction_expansion
from r2morph.mutations.instruction_expansion import InstructionExpansionPass
from r2morph.session import MorphSession
from tests.integration.test_elf_arm32_native import _arm32_compute_state
from tests.utils.assertions import expect
from tests.utils.process import run_command

_A32_MOV_R2_ZERO = bytes.fromhex("00 20 a0 e3")
_A32_EOR_R2_ZERO = bytes.fromhex("02 20 22 e0")
_NZCV_STATES = tuple(range(16))
_INPUTS = (0, 0xFFFFFFFF)

_FIXTURE_ASSEMBLY = """\
.syntax unified
.arm
.text
.global _start
.type _start,%function
_start:
    bl compute
    cmp r2, #0
    moveq r0, #42
    movne r0, #99
    mov r7, #1
    svc #0
.size _start, .-_start
.global compute
.type compute,%function
compute:
    mov r2, #0
    bx lr
    .rept 5
    nop
    .endr
.size compute, .-compute
"""


def _require_qemu_toolchain() -> tuple[str, str]:
    if platform.system() != "Linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        pytest.skip("ELF ARM32/A32 instruction expansion evidence requires Linux x86-64 with QEMU user mode")
    compiler = shutil.which("arm-linux-gnueabihf-gcc")
    emulator = shutil.which("qemu-arm")
    if compiler is None or emulator is None:
        pytest.skip("ELF ARM32/A32 instruction expansion evidence requires arm-linux-gnueabihf-gcc and qemu-arm")
    return compiler, emulator


def _build_fixture(tmp_path: Path) -> Path:
    compiler, _ = _require_qemu_toolchain()
    source = tmp_path / "arm32_a32_mov_zero_eor.S"
    image = tmp_path / "arm32_a32_mov_zero_eor"
    source.write_text(_FIXTURE_ASSEMBLY, encoding="ascii")
    run_command(
        [
            compiler,
            "-marm",
            "-nostdlib",
            "-static",
            "-Wl,-e,_start",
            "-x",
            "assembler",
            "-o",
            image,
            source,
        ],
        check=True,
        text=True,
    )
    return image


def _run_qemu(image: Path) -> tuple[int, str, str]:
    _, emulator = _require_qemu_toolchain()
    result = run_command([emulator, image], text=True, timeout=30)
    return result.returncode, result.stdout, result.stderr


def _compute_code(image: Path) -> tuple[int, int, bytes]:
    with Binary(image) as binary:
        binary.analyze("aaa")
        function = next(
            function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
        )
        address, size = int(function["addr"]), int(function["size"])
        return address, size, binary.read_bytes(address, size)


def _state_matrix(image: Path) -> dict[tuple[int, int], tuple[Any, ...]]:
    address, _size, code = _compute_code(image)
    return {
        (input_value, nzcv): _arm32_compute_state(code, address, input_value, nzcv << 28)
        for input_value in _INPUTS
        for nzcv in _NZCV_STATES
    }


def _new_pass(probability: float) -> InstructionExpansionPass:
    return InstructionExpansionPass({"max_expansions_per_function": 1, "probability": probability, "seed": 20261217})


def _force_eor(monkeypatch: pytest.MonkeyPatch) -> None:
    def select_eor(candidates: list[list[tuple[str, ...]]]) -> list[tuple[str, ...]]:
        eor = next((candidate for candidate in candidates if candidate[0][0] == "eor"), None)
        if eor is None:
            raise AssertionError(f"EOR alternative missing from A32 MOV-zero candidates: {candidates!r}")
        return eor

    monkeypatch.setattr(instruction_expansion.random, "choice", select_eor)


def _target_candidate(binary: Binary) -> dict[str, Any]:
    function = next(
        function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
    )
    return next(
        instruction
        for instruction in binary.get_function_disasm(function["addr"])
        if bytes.fromhex(str(instruction.get("bytes", ""))) == _A32_MOV_R2_ZERO
    )


def _assert_exact_rewrite(mutation_pass: InstructionExpansionPass) -> None:
    records = mutation_pass.get_records()
    expect(len(records) == 1, f"expected exactly one A32 MOV-zero rewrite: {records!r}")
    record = records[0]
    expect(record.original_disasm == "mov r2, 0", record.to_dict())
    expect(record.mutated_disasm == "eor r2, r2, r2", record.to_dict())
    expect(record.original_bytes.lower() == _A32_MOV_R2_ZERO.hex(), f"unexpected MOV encoding: {record.original_bytes}")
    expect(record.mutated_bytes.lower() == _A32_EOR_R2_ZERO.hex(), f"unexpected EOR encoding: {record.mutated_bytes}")


@pytest.mark.integration
def test_elf_arm32_a32_mov_zero_to_eor_preserves_registers_and_all_nzcv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    image = _build_fixture(tmp_path)
    original_execution = _run_qemu(image)
    expect(original_execution == (42, "", ""), f"unmutated A32 fixture failed in QEMU: {original_execution!r}")
    before = _state_matrix(image)
    expect(len(before) == len(_INPUTS) * 16, "A32 state matrix omitted one or more NZCV/input combinations")

    _force_eor(monkeypatch)
    mutation_pass = _new_pass(1.0)
    with Binary(image, writable=True) as binary:
        binary.analyze("aaa")
        function = next(
            function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
        )
        candidate = _target_candidate(binary)
        monkeypatch.setattr(mutation_pass, "_get_instructions", lambda *_args: [candidate])
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result.get("mutations_applied") == 1, f"A32 EOR alternative was not selected: {result!r}")
    _assert_exact_rewrite(mutation_pass)
    after = _state_matrix(image)
    expect(before == after, "MOV-zero to EOR changed full register, NZCV, SP/LR, or stack state")
    for (input_value, nzcv), state in after.items():
        expect(state[2] == 0, f"EOR failed to clear r2 for {input_value=:#x}, {nzcv=:#x}: {state!r}")
        expect(
            ((state[15] >> 28) & 0xF) == nzcv,
            f"EOR changed initial NZCV for {input_value=:#x}, {nzcv=:#x}: {state[15]:#x}",
        )
    expect(_run_qemu(image) == original_execution, "A32 EOR rewrite changed QEMU process behavior")


@pytest.mark.integration
def test_elf_arm32_a32_mov_zero_to_eor_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    image = _build_fixture(tmp_path)
    original_image = image.read_bytes()
    original_execution = _run_qemu(image)
    mutation_pass = _new_pass(0.0)
    with Binary(image, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result.get("mutations_applied") == 0, f"probability=0 expanded A32 MOV-zero: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained A32 MOV-zero expansion records")
    expect(image.read_bytes() == original_image, "probability=0 changed the complete A32 ELF image")
    expect(_run_qemu(image) == original_execution, "probability=0 changed QEMU execution")


@pytest.mark.integration
def test_elf_arm32_a32_mov_zero_to_eor_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    image = _build_fixture(tmp_path)
    original_image = image.read_bytes()
    original_execution = _run_qemu(image)
    before = _state_matrix(image)
    _force_eor(monkeypatch)
    mutation_pass = _new_pass(1.0)
    injected = False

    with Binary(image, writable=True) as binary:
        binary.analyze("aaa")
        function = next(
            function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
        )
        candidate = _target_candidate(binary)
        address = int(candidate["addr"])
        monkeypatch.setattr(mutation_pass, "_get_instructions", lambda *_args: [candidate])
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        real_write = binary.write_bytes

        def partial_write(location: int, data: bytes) -> bool:
            nonlocal injected
            if location == address and not injected and data != binary.read_bytes(location, len(data)):
                expect(data == _A32_EOR_R2_ZERO, f"unexpected replacement payload: {data.hex()}")
                injected = True
                expect(real_write(location, data[:2]), "could not inject a partial A32 EOR write")
                expect(binary.read_bytes(location, 2) == data[:2], "injected A32 EOR prefix was not written")
                return False
            return real_write(location, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(injected, "A32 EOR profile did not reach partial-write injection")
    expect(result.get("mutations_applied") == 0, f"partial A32 EOR write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial A32 EOR write retained mutation records")
    expect(image.read_bytes() == original_image, "partial A32 EOR write did not restore the full ELF image")
    expect(_state_matrix(image) == before, "partial A32 EOR rollback changed full architectural state")
    expect(_run_qemu(image) == original_execution, "partial A32 EOR rollback changed QEMU execution")


@pytest.mark.integration
def test_elf_arm32_a32_mov_zero_to_eor_validator_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_path = _build_fixture(tmp_path)
    original_image = original_path.read_bytes()
    original_execution = _run_qemu(original_path)
    original_states = _state_matrix(original_path)
    session = MorphSession(tmp_path / "elf-arm32-a32-mov-zero-eor-validator-rollback")
    image = session.start(original_path)
    validations: list[dict[str, Any]] = []
    _force_eor(monkeypatch)
    mutation_pass = _new_pass(1.0)
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(image, writable=True) as binary:
        binary.analyze("aaa")
        function = next(
            function for function in binary.get_functions() if str(function.get("name", "")).endswith("compute")
        )
        candidate = _target_candidate(binary)
        monkeypatch.setattr(mutation_pass, "_get_instructions", lambda *_args: [candidate])
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result.get("mutations_applied") == 0, f"validator-rejected A32 EOR was counted: {result!r}")
    expect(len(validations) == 1, f"A32 EOR did not reach validation once: {validations!r}")
    expect(validations[0].get("mutated_disasm") == "eor r2, r2, r2", validations)
    expect(not mutation_pass.get_records(), "validator rejection retained A32 EOR mutation records")
    expect(image.read_bytes() == original_image, "validator rejection changed the full A32 ELF image")
    expect(_state_matrix(image) == original_states, "validator rejection changed A32 architectural state")
    expect(_run_qemu(image) == original_execution, "validator rejection changed QEMU execution")
    expect(session.cleanup(), "A32 EOR validator session cleanup failed")
