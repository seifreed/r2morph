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
from r2morph.mutations.base import MutationRollbackError
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.platform.pe_handler import PEHandler
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_control_flow_flattening.exe"
_FIXTURE_SHA256 = "36e6070240173c586b2eea2fca1bb084de4ea79a5ebc023d70f21dd8545cae66"
_PAGE_SIZE = 0x1000
_ARM64_BITS = 64
_INPUTS = (0, 1, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000)


def _run_arm64_function(code: bytes, address: int, value: int) -> tuple[object, ...]:
    page = address & ~(_PAGE_SIZE - 1)
    stop = page + 3 * _PAGE_SIZE
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    emulator.mem_write(page + 2 * _PAGE_SIZE, b"\xa5" * 64)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE + 64)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0x50000000)
    emulator.emu_start(address, stop, count=256)
    registers = tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31))
    vectors = tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{index}")) for index in range(32))
    state = (
        registers,
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPCR),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPSR),
        vectors,
        bytes(emulator.mem_read(page + _PAGE_SIZE, 3 * _PAGE_SIZE)),
    )
    emulator.emu_stop()
    return state


@pytest.mark.integration
def test_pe_arm64_block_reordering_preserves_full_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    fixture_bytes = target.read_bytes()
    expect(hashlib.sha256(fixture_bytes).hexdigest() == _FIXTURE_SHA256)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function.get("addr", function.get("offset", 0)))
        size = int(function["size"])
        original_function = binary.read_bytes(address, size)
        before = [_run_arm64_function(original_function, address, value) for value in _INPUTS]
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        mutated_function = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated_function, address, value) for value in _INPUTS]
        support = mutation_pass.get_support()

    expect(
        architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS
        and support.supports("PE", "arm64"),
        architecture,
    )
    expect(result["mutations_applied"] == 1 and mutated_function != original_function, result)
    expect(before == after, "PE ARM64 block reordering changed machine state or memory observables")
    expect([state[0][0] for state in after] == [0xFFFFFFFF, 2, 0, 0x80000000, 0x80000001])

    handler = PEHandler(target)
    expect(handler.fix_checksum(), "failed to repair the PE checksum")
    expect(handler.validate_integrity()[0], "PE ARM64 integrity validation failed after block reordering")


@pytest.mark.integration
def test_pe_arm64_block_reordering_rejects_pc_relative_data_without_mutation(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function["addr"])
        size = int(function["size"])
        # ADRP is outside this cell's literal instruction subset.
        expect(binary.write_bytes(address + 8, bytes.fromhex("00000090")))
        binary.analyze("aaa")
        before = binary.read_bytes(address, size)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        after = binary.read_bytes(address, size)

    expect(result["mutations_applied"] == 0 and before == after, result)


def test_pe_arm64_block_reordering_preserves_native_process_result(tmp_path: Path) -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")
    expect(platform.system() == "Windows" and os.environ.get("R2MORPH_RUNNER_ARCH") == "ARM64")
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)

    original = subprocess.run([str(_FIXTURE)], capture_output=True, timeout=10, check=False)  # noqa: S603
    expect(original.returncode == 0, f"original PE ARM64 block-reordering fixture failed: {original!r}")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE ARM64 image is invalid")
    mutated = subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603

    expect(
        result["mutations_applied"] == 1
        and (mutated.returncode, mutated.stdout, mutated.stderr)
        == (original.returncode, original.stdout, original.stderr),
        {
            "mutations_applied": result["mutations_applied"],
            "original_exit_code": original.returncode,
            "mutated_exit_code": mutated.returncode,
        },
    )


def test_pe_arm64_block_reordering_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = BlockReorderingPass({"probability": 0.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
    expect(result["mutations_applied"] == 0, f"probability=0 reordered PE ARM64 blocks: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARM64 block-reordering records")
    expect(target.read_bytes() == original, "probability=0 changed the complete PE ARM64 image")


def test_pe_arm64_block_reordering_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    session = MorphSession(tmp_path / "pe-arm64-block-reordering-validation-rejection")
    target = session.start(_FIXTURE)
    validations: list[dict[str, Any]] = []
    mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
    expect(validations, "PE ARM64 block reordering did not reach validation")
    expect(result["mutations_applied"] == 0, f"rejected PE ARM64 reorder was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained PE ARM64 reorder records")
    expect(target.read_bytes() == original, "validation rejection changed the full PE ARM64 image")
    expect(session.cleanup(), "PE ARM64 block-reordering validation session cleanup failed")


def test_pe_arm64_block_reordering_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "original PE ARM64 image is invalid")
    original = target.read_bytes()
    write_state: dict[str, Any] = {}
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function["addr"])
        real_write = binary.write_bytes

        def partial_write(write_address: int, data: bytes) -> bool:
            if write_address == address and not write_state:
                original_function = binary.read_bytes(write_address, len(data))
                first_changed = next(
                    (
                        index
                        for index, (before, after) in enumerate(zip(original_function, data, strict=True))
                        if before != after
                    ),
                    None,
                )
                expect(first_changed is not None, "PE ARM64 block reordering produced no changed function bytes")
                partial_length = int(first_changed) + 1
                expect(partial_length < len(data), "PE ARM64 test mutation has no partial-write range")
                write_state.update(address=write_address, size=len(data), partial_length=partial_length)
                expect(
                    real_write(write_address, data[:partial_length]),
                    "could not inject partial PE ARM64 code write",
                )
                return False
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
    expect(write_state.get("size", 0) > 1, "PE ARM64 reordering did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"partial PE ARM64 reorder was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE ARM64 reorder records")
    expect(target.read_bytes() == original, "partial write changed the full PE ARM64 image")
    expect(PEHandler(target).validate_integrity()[0], "partial-write rollback left the PE ARM64 image invalid")


def test_pe_arm64_block_reordering_incomplete_successful_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "original PE ARM64 image is invalid")
    original = target.read_bytes()
    write_state: dict[str, int] = {}
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function["addr"])
        real_write = binary.write_bytes

        def incomplete_success(write_address: int, data: bytes) -> bool:
            if write_address == address and not write_state:
                original_function = binary.read_bytes(write_address, len(data))
                first_changed = next(
                    (
                        index
                        for index, (before, after) in enumerate(zip(original_function, data, strict=True))
                        if before != after
                    ),
                    None,
                )
                expect(first_changed is not None, "PE ARM64 block reordering produced no changed function bytes")
                partial_length = int(first_changed) + 1
                expect(partial_length < len(data), "PE ARM64 test mutation has no partial-write range")
                write_state["length"] = partial_length
                expect(
                    real_write(write_address, data[:partial_length]),
                    "could not inject incomplete successful PE ARM64 write",
                )
                return True
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", incomplete_success)
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
    expect(write_state.get("length", 0) > 0, "PE ARM64 reordering did not reach the incomplete successful write")
    expect(result["mutations_applied"] == 0, f"incomplete PE ARM64 reorder was counted: {result!r}")
    expect(not mutation_pass.get_records(), "incomplete-write rollback retained PE ARM64 reorder records")
    expect(target.read_bytes() == original, "incomplete successful write changed the full PE ARM64 image")
    expect(handler.validate_integrity()[0], "incomplete-write rollback left the PE ARM64 image invalid")


def test_pe_arm64_block_reordering_unrecoverable_partial_write_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function["addr"])
        real_write = binary.write_bytes
        injected = False

        def fail_partial_and_restore(write_address: int, data: bytes) -> bool:
            nonlocal injected
            if write_address == address and not injected:
                injected = True
                original_function = binary.read_bytes(write_address, len(data))
                first_changed = next(
                    (
                        index
                        for index, (before, after) in enumerate(zip(original_function, data, strict=True))
                        if before != after
                    ),
                    None,
                )
                expect(first_changed is not None, "PE ARM64 block reordering produced no changed function bytes")
                partial_length = int(first_changed) + 1
                expect(partial_length < len(data), "PE ARM64 test mutation has no partial-write range")
                expect(
                    real_write(write_address, data[:partial_length]),
                    "could not inject unrecoverable PE ARM64 partial write",
                )
                return False
            if write_address == address:
                return False
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_partial_and_restore)
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        with pytest.raises(MutationRollbackError, match="PE ARM64 block reordering could not restore"):
            mutation_pass.apply(binary)
