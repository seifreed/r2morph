"""Bounded emulated FunctionOutlining evidence for PE AArch64."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.function_outlining import FunctionOutliningPass
from tests.utils.assertions import expect
from tests.utils.pe_arm64_addresses import pe_arm64_address, pe_arm64_rva

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "function_outlining_pe_arm64.exe"
_FIXTURE_SHA256 = "663d71c6a81d8e55702d43db0f31e439799bbcd0919b0c7d8b595b58a642a041"
_TEXT_ADDRESS = 0x1000
_FUNCTION_ADDRESS = 0x1000
_OUTLINED_ADDRESS = 0x1004
_OUTLINED_SIZE = 12
_CAVE_ADDRESS = 0x1030
_RETURN_ADDRESS = 0x1FFC
_STACK_ADDRESS = 0x3000


def _emulate(text: bytes, value: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(UC_ARCH_ARM64, UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    emulator.mem_map(_TEXT_ADDRESS, 0x1000, UC_PROT_ALL)
    emulator.mem_write(_TEXT_ADDRESS, text)
    emulator.mem_map(_STACK_ADDRESS, 0x1000, UC_PROT_ALL)
    stack_start = _STACK_ADDRESS + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index * 0x101)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _RETURN_ADDRESS)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_ADDRESS + 0x800)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0x01000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0x00000008)
    for index in range(32):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), (1 << (index % 127)) | index)
    emulator.emu_start(_FUNCTION_ADDRESS, _RETURN_ADDRESS, count=64)
    return (
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)),
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{index}")) for index in range(32)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPCR),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPSR),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@pytest.mark.integration
def test_pe_arm64_function_outlining_preserves_emulated_state(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start, text_size = int(text["vaddr"]), int(text["size"])
        original_text = binary.read_bytes(text_start, text_size)
        cases = [(value, flags) for value in (0, 1, 9, 10, 11, 0x12345678, 0xFFFFFFFF) for flags in range(16)]
        before = [_emulate(original_text, value, flags) for value, flags in cases]

        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(text_start, text_size)
        support = mutation_pass.get_support()
        binary.save()

    after_file = target.read_bytes()
    after = [_emulate(mutated_text, value, flags) for value, flags in cases]
    cave_offset = int(text["paddr"]) + pe_arm64_address(_CAVE_ADDRESS, text_start) - text_start
    block_offset = int(text["paddr"]) + pe_arm64_address(_OUTLINED_ADDRESS, text_start) - text_start
    changed = {offset for offset, (old, new) in enumerate(zip(original_file, after_file, strict=True)) if old != new}
    expect(support.supports("PE", "arm64"), support)
    expect(result["functions_outlined"] == 1 and result["chunks_relocated"] == 1 and len(records) == 1, result)
    expect(pe_arm64_rva(records[0]["start_address"]) == _OUTLINED_ADDRESS)
    expect(records[0]["size"] == _OUTLINED_SIZE)
    expect(before == after, "outlined PE AArch64 chunk changed architectural state")
    expect([state[0][0] for state in after[::16]] == [0xFFFFFFFD, 0xFFFFFFFE, 6, 7, 13, 0x1234567A, 0xFFFFFFFC])
    expect(
        bool(changed)
        and changed
        <= (set(range(block_offset, block_offset + _OUTLINED_SIZE)) | set(range(cave_offset, cave_offset + 16))),
        changed,
    )
    expect(len(original_file) == len(after_file), "function outlining changed PE layout")


@pytest.mark.integration
def test_pe_arm64_function_outlining_rejects_relocations_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    monkeypatch.setattr(FunctionOutliningPass, "_pe_arm64_has_no_relocations", staticmethod(lambda _binary: False))
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        writes: list[tuple[int, bytes]] = []
        write_bytes = binary.write_bytes

        def track_writes(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_writes)
        result = FunctionOutliningPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0)
    expect(not writes, f"unsafe relocated PE ARM64 input attempted writes: {writes!r}")
    expect(target.read_bytes() == before, "relocated PE ARM64 image was modified")


@pytest.mark.integration
def test_pe_arm64_function_outlining_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        writes: list[tuple[int, bytes]] = []
        write_bytes = binary.write_bytes

        def track_writes(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_writes)
        mutation_pass = FunctionOutliningPass({"probability": 0.0, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero outlining retained mutation records")
    expect(not writes, f"probability-zero outlining attempted writes: {writes!r}")
    expect(target.read_bytes() == original, "probability-zero outlining changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_function_outlining_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes
        pending_rollbacks: dict[int, bytes] = {}
        partial_failures: list[tuple[int, bytes]] = []

        def inject_partial_write_failure(address: int, payload: bytes) -> bool:
            rollback = pending_rollbacks.get(address)
            if rollback is not None and payload == rollback:
                pending_rollbacks.pop(address)
                return write_bytes(address, payload)

            before = binary.read_bytes(address, len(payload))
            if payload == before:
                return write_bytes(address, payload)
            first_change = next(
                (index for index, pair in enumerate(zip(before, payload, strict=True)) if pair[0] != pair[1]), None
            )
            expect(first_change is not None, "failure injection found no changed PE ARM64 byte")
            prefix_length = first_change + 1
            expect(write_bytes(address, payload[:prefix_length]), "could not inject partial PE ARM64 write")
            expect(
                binary.read_bytes(address, prefix_length) == payload[:prefix_length],
                "failure injection did not leave the intended partial PE ARM64 bytes",
            )
            pending_rollbacks[address] = before
            partial_failures.append((address, bytes(payload)))
            return False

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write_failure)
        mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(bool(partial_failures), "FunctionOutlining did not reach a changed PE ARM64 write")
    expect(result["chunks_relocated"] == 0, f"FunctionOutlining accepted a rejected partial write: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write failure retained FunctionOutlining records")
    expect(not pending_rollbacks, f"partial-write rollback was not completed: {pending_rollbacks!r}")
    expect(target.read_bytes() == original, "partial FunctionOutlining write changed the on-disk PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_function_outlining_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []
    mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})
    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda *_args: {},
        validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(bool(validations), "validator did not inspect the PE ARM64 FunctionOutlining record")
    expect(result["chunks_relocated"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained FunctionOutlining records")
    expect(target.read_bytes() == original, "validator rejection changed the on-disk PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_function_outlining_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def raise_validation_error(_binary: Any, record: dict[str, Any]) -> Any:
        validations.append(record)
        raise RuntimeError("injected PE ARM64 FunctionOutlining validation failure")

    mutation_pass = FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207})
    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda *_args: {},
        validate_mutation=raise_validation_error,
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(RuntimeError, match="injected PE ARM64 FunctionOutlining validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(bool(validations), "PE ARM64 FunctionOutlining did not reach the raising validator")
    expect(not mutation_pass.get_records(), "validator exception retained FunctionOutlining records")
    expect(target.read_bytes() == original, "validator exception changed the on-disk PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_function_outlining_rejects_unwind_sections_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        get_sections = binary.get_sections
        monkeypatch.setattr(
            binary,
            "get_sections",
            lambda: [*get_sections(), {"name": ".pdata", "size": 8, "vaddr": 0x2000, "vsize": 8, "perm": "-r--"}],
        )
        result = FunctionOutliningPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()
    expect(result["chunks_relocated"] == 0)
    expect(target.read_bytes() == before, "PE ARM64 image with unwind records was modified")


@pytest.mark.integration
def test_pe_arm64_function_outlining_rejects_interior_xrefs_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        cmdj = binary.r2.cmdj
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        interior_address = pe_arm64_address(_OUTLINED_ADDRESS + 4, int(text["vaddr"]))

        def cmdj_with_interior_xref(command: str) -> Any:
            if command == f"axtj @ 0x{interior_address:x}":
                return [{"from": interior_address + 0xFC, "type": "CODE"}]
            return cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", cmdj_with_interior_xref)
        FunctionOutliningPass({"probability": 1.0, "max_functions": 1, "seed": 20261207}).apply(binary)
        binary.save()
    expect(
        target.read_bytes()[516:528] == before[516:528],
        "PE ARM64 block with an interior xref was modified",
    )
