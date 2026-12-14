"""Bounded emulated CodeMobility evidence for PE AArch64."""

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
from r2morph.mutations.code_mobility import CodeMobilityPass
from tests.utils.assertions import expect
from tests.utils.pe_arm64_addresses import pe_arm64_address, pe_arm64_rva

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "code_mobility_pe_arm64.exe"
_FIXTURE_SHA256 = "3315c8df77222c12d4956ed578a4f3ba47bc7166680ed53fe1a07c71d71de40d"
_TEXT_ADDRESS = 0x1000
_FUNCTION_ADDRESS = 0x1000
_MOVED_BLOCK_ADDRESS = 0x100C
_MOVED_BLOCK_SIZE = 8
_CAVE_ADDRESS = 0x1020
_RETURN_ADDRESS = 0x1FFC
_STACK_ADDRESS = 0x3000


def _configured_pass(probability: float = 1.0) -> CodeMobilityPass:
    return CodeMobilityPass({"probability": probability, "seed": 31})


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
def test_pe_arm64_code_mobility_preserves_emulated_state(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start, text_size = int(text["vaddr"]), int(text["size"])
        original_text = binary.read_bytes(text_start, text_size)
        inputs = (0, 1, 9, 10, 11, 0x12345678, 0xFFFFFFFF)
        before = [_emulate(original_text, value, flags) for value in inputs for flags in range(16)]

        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(text_start, text_size)
        support = mutation_pass.get_support()
        binary.save()

    after_file = target.read_bytes()
    after = [_emulate(mutated_text, value, flags) for value in inputs for flags in range(16)]
    cave_offset = int(text["paddr"]) + pe_arm64_address(_CAVE_ADDRESS, text_start) - text_start
    block_offset = int(text["paddr"]) + pe_arm64_address(_MOVED_BLOCK_ADDRESS, text_start) - text_start
    changed = {offset for offset, (old, new) in enumerate(zip(original_file, after_file, strict=True)) if old != new}
    expect(support.supports("PE", "arm64"), support)
    expect(result["blocks_moved"] == 1 and len(records) == 1, result)
    expect(pe_arm64_rva(records[0]["start_address"]) == _MOVED_BLOCK_ADDRESS)
    expect(pe_arm64_rva(records[0]["metadata"]["cave_address"]) == _CAVE_ADDRESS)
    expect(before == after, "relocated PE AArch64 block changed architectural state")
    expect([state[0][0] for state in after[::16]] == [0xFFFFFFFD, 0xFFFFFFFE, 6, 7, 13, 0x1234567A, 0xFFFFFFFC])
    expect(
        bool(changed)
        and changed
        <= (
            set(range(block_offset, block_offset + _MOVED_BLOCK_SIZE))
            | set(range(cave_offset, cave_offset + _MOVED_BLOCK_SIZE))
        ),
        changed,
    )
    expect(len(original_file) == len(after_file), "code mobility changed PE layout")


@pytest.mark.integration
def test_pe_arm64_code_mobility_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256)
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = _configured_pass(probability=0.0)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["blocks_moved"] == 0, f"probability=0 moved a PE ARM64 block: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARM64 mobility records")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_code_mobility_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    original_image = _FIXTURE.read_bytes()
    shutil.copyfile(_FIXTURE, target)
    partial_writes: list[tuple[int, int]] = []
    originals: dict[tuple[int, int], bytes] = {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            old = binary.read_bytes(address, len(data))
            key = (address, len(data))
            if key in originals and data == originals[key]:
                return real_write(address, data)
            if data != old:
                if partial_writes:
                    return False
                expect(len(data) > 1, "PE ARM64 code-mobility write is too small to inject a partial write")
                partial_size = max(1, len(data) // 2)
                expect(partial_size < len(data), "PE ARM64 code-mobility partial write covers the full range")
                expect(
                    real_write(address, data[:partial_size]),
                    "could not inject partial PE ARM64 code-mobility write",
                )
                partial_writes.append((address, len(data)))
                originals[key] = old
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = _configured_pass()
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "PE ARM64 code mobility did not reach the injected partial write")
    expect(result["blocks_moved"] == 0, f"partial PE ARM64 mobility write was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained a PE ARM64 mobility record")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_code_mobility_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original_image = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    validations: list[dict[str, Any]] = []
    mutation_pass = _configured_pass()
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        checkpoint_per_mutation=True,
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "PE ARM64 code mobility did not reach validation")
    expect(result["blocks_moved"] == 0, f"validation-rejected PE ARM64 mobility was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained a PE ARM64 mobility record")
    expect(target.read_bytes() == original_image, "validation rejection changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_code_mobility_validation_exception_restores_full_image(tmp_path: Path) -> None:
    original_image = _FIXTURE.read_bytes()
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    mutation_pass = _configured_pass()

    def raise_validation_error(*_args: Any) -> Any:
        raise RuntimeError("forced code mobility validation error")

    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=raise_validation_error,
        ),
        checkpoint_per_mutation=True,
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(RuntimeError, match="forced code mobility validation error"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validation exception retained a PE ARM64 mobility record")
    expect(target.read_bytes() == original_image, "validation exception changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_code_mobility_rejects_relocated_images_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        monkeypatch.setattr(CodeMobilityPass, "_pe_arm64_has_no_relocations", staticmethod(lambda _binary: False))
        result = CodeMobilityPass({"probability": 1.0, "seed": 31}).apply(binary)
        binary.save()
    expect(result["blocks_moved"] == 0)
    expect(target.read_bytes() == before, "relocated PE image was modified")


@pytest.mark.integration
def test_pe_arm64_code_mobility_rejects_unwind_sections_without_writes(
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
            lambda: [*get_sections(), {"name": ".pdata", "size": 8, "vaddr": 0x3000, "vsize": 8, "perm": "-r--"}],
        )
        result = CodeMobilityPass({"probability": 1.0, "seed": 31}).apply(binary)
        binary.save()
    expect(result["blocks_moved"] == 0)
    expect(target.read_bytes() == before, "PE image with unwind records was modified")


@pytest.mark.integration
def test_pe_arm64_code_mobility_rejects_interior_xrefs_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text["vaddr"])
        interior_targets = {
            pe_arm64_address(_MOVED_BLOCK_ADDRESS + 4, text_start),
            pe_arm64_address(0x1018, text_start),
        }
        source_address = pe_arm64_address(0x1004, text_start)
        injected_targets: set[int] = set()
        cmdj = binary.r2.cmdj

        def cmdj_with_interior_xref(command: str) -> Any:
            if command.startswith("axtj @ 0x"):
                queried_target = int(command.rsplit("0x", 1)[1], 16)
                if queried_target in interior_targets:
                    injected_targets.add(queried_target)
                    return [{"from": source_address, "type": "CODE"}]
            return cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", cmdj_with_interior_xref)
        result = CodeMobilityPass({"probability": 1.0, "seed": 31}).apply(binary)
        binary.save()
    expect(injected_targets, f"the fixture's interior xref was not injected; expected {interior_targets}")
    expect(result["blocks_moved"] == 0)
    expect(target.read_bytes() == before, "block with an interior incoming reference was modified")
