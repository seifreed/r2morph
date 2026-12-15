"""Bounded emulated CodeMobility evidence for Mach-O A32 objects."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_ALL, arm_const

from r2morph.core.binary import Binary
from r2morph.mutations.code_mobility import CodeMobilityPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "code_mobility_macho_arm32.o"
_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "code_mobility_macho_arm32.s"
_FIXTURE_SHA256 = "9e0d1b474db9da795f93b3124cfde32cf4facafa023728970b53e4f32d61397c"
_SOURCE_SHA256 = "29ecc8eef70344a813a757c9ebd4d718ba6cae78f8a264cdc5d917f105763fe9"
_TEXT_ADDRESS = 0
_FUNCTION_ADDRESS = 0
_FUNCTION_SIZE = 12
_ARM32_BITS = 32
_CAVE_ADDRESS = 12
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
_RETURN_ADDRESS = _CODE_BASE + 0x1FFC


def _emulate(text: bytes, r0: int, r1: int, r2: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(UC_ARCH_ARM, UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    emulator.mem_map(_CODE_BASE, 0x2000, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, text)
    emulator.mem_map(_STACK_BASE, 0x1000, UC_PROT_ALL)
    emulator.reg_write(arm_const.UC_ARM_REG_CPSR, 0x10 | (nzcv << 28))
    for index in range(13):
        emulator.reg_write(getattr(arm_const, f"UC_ARM_REG_R{index}"), 0x1010101 * (index + 1))
    emulator.reg_write(arm_const.UC_ARM_REG_R0, r0)
    emulator.reg_write(arm_const.UC_ARM_REG_R1, r1)
    emulator.reg_write(arm_const.UC_ARM_REG_R2, r2)
    emulator.reg_write(arm_const.UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(arm_const.UC_ARM_REG_LR, _RETURN_ADDRESS)
    emulator.emu_start(_CODE_BASE + _TEXT_ADDRESS, _RETURN_ADDRESS, count=64)
    return (
        tuple(emulator.reg_read(getattr(arm_const, f"UC_ARM_REG_R{index}")) for index in range(13)),
        emulator.reg_read(arm_const.UC_ARM_REG_SP),
        emulator.reg_read(arm_const.UC_ARM_REG_LR),
        emulator.reg_read(arm_const.UC_ARM_REG_CPSR),
        emulator.reg_read(arm_const.UC_ARM_REG_PC),
    )


def _analyze_fixture(binary: Binary) -> tuple[dict[str, Any], dict[str, Any]]:
    binary.analyze("aaa")
    text = next(section for section in binary.get_sections() if str(section.get("name", "")).endswith("__text"))
    # Mach-O object symbols are not consistently surfaced as functions by `aaa`.
    binary.r2.cmd(f"af @ 0x{_FUNCTION_ADDRESS:x}")
    binary._functions_cache = None
    function = next(function for function in binary.get_functions() if function.get("addr") == _FUNCTION_ADDRESS)
    return text, function


@pytest.mark.integration
def test_macho_arm32_code_mobility_preserves_emulated_state(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    expect(hashlib.sha256(_SOURCE.read_bytes()).hexdigest() == _SOURCE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        text, function = _analyze_fixture(binary)
        text_start = int(text["vaddr"])
        text_size = int(text["size"])
        text_before = binary.read_bytes(text_start, text_size)
        inputs = ((0, 0, 0), (1, 0x1234, 0x55), (0xFFFFFFFE, 0xDEADBEEF, 0x01010101), (0x7FFFFFFF, 5, 0x80000000))
        flags = (0, 1, 8, 15)
        before = [_emulate(text_before, *values, nzcv) for values in inputs for nzcv in flags]
        mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        text_after = binary.read_bytes(text_start, text_size)
        support = mutation_pass.get_support()
        binary.save()

    mutated_file = target.read_bytes()
    after = [_emulate(text_after, *values, nzcv) for values in inputs for nzcv in flags]
    text_file_start = int(text["paddr"])
    changed = {offset for offset, (old, new) in enumerate(zip(original_file, mutated_file, strict=True)) if old != new}
    allowed = set(range(text_file_start, text_file_start + _FUNCTION_SIZE)) | set(
        range(text_file_start + _CAVE_ADDRESS, text_file_start + _CAVE_ADDRESS + _FUNCTION_SIZE)
    )
    with Binary(target) as reopened:
        reopened.analyze("aa")
        architecture = reopened.get_arch_info()
        file_type = (reopened.r2.cmdj("ij") or {}).get("core", {}).get("type")

    expect(support.supports("Mach-O", "arm"), support)
    expect(architecture["format"] == "MACH0" and architecture["bits"] == _ARM32_BITS)
    expect(file_type == "Relocatable object")
    expect(result["blocks_moved"] == 1 and len(records) == 1, result)
    expect(records[0]["metadata"]["cave_address"] == _CAVE_ADDRESS)
    expect(records[0]["metadata"]["architecture_mode"] == "A32")
    expect(before == after, "Mach-O A32 code mobility changed architectural state")
    expect([state[0][0] for state in after[:: len(flags)]] == [value[0] + 7 & 0xFFFFFFFF for value in inputs])
    expect(bool(changed) and changed <= allowed, changed)
    expect(len(original_file) == len(mutated_file), "Mach-O object layout changed")
    expect(int(function["size"]) == _FUNCTION_SIZE)


@pytest.mark.integration
@pytest.mark.parametrize("rejection", ("interior_xref", "unwind", "relocation"))
def test_macho_arm32_code_mobility_rejections_are_byte_invariant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rejection: str
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze_fixture(binary)
        if rejection == "interior_xref":
            cmdj = binary.r2.cmdj

            def cmdj_with_interior_xref(command: str) -> Any:
                if command == f"axtj @ 0x{_FUNCTION_ADDRESS + 4:x}":
                    return [{"from": _FUNCTION_ADDRESS + 0x40, "type": "CODE"}]
                return cmdj(command)

            monkeypatch.setattr(binary.r2, "cmdj", cmdj_with_interior_xref)
        elif rejection == "unwind":
            get_sections = binary.get_sections
            monkeypatch.setattr(
                binary,
                "get_sections",
                lambda: [*get_sections(), {"name": "0..__eh_frame", "size": 8, "vaddr": 0x100, "perm": "-r--"}],
            )
        else:
            get_disasm = binary.get_function_disasm
            disassembly = get_disasm(_FUNCTION_ADDRESS)
            disassembly[0]["reloc"] = True
            monkeypatch.setattr(binary, "get_function_disasm", lambda _address: disassembly)

        result = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31}).apply(binary)
        binary.save()
    expect(result["blocks_moved"] == 0, result)
    expect(target.read_bytes() == original, f"Mach-O A32 object rejected for {rejection} was modified")


@pytest.mark.integration
def test_macho_arm32_code_mobility_probability_zero_preserves_full_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _analyze_fixture(binary)
        mutation_pass = CodeMobilityPass({"probability": 0.0, "max_blocks": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        binary.save()
    expect(result["blocks_moved"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained an ARM32 mobility record")
    expect(target.read_bytes() == original, "probability=0 changed the complete Mach-O A32 object")


@pytest.mark.integration
def test_macho_arm32_code_mobility_partial_entry_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    partial_write_applied = False
    writes: list[tuple[int, bytes]] = []
    with Binary(target, writable=True) as binary:
        _analyze_fixture(binary)
        write_bytes = binary.write_bytes

        def partial_entry_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_applied
            writes.append((address, data))
            if (
                address == _FUNCTION_ADDRESS
                and data != original[_FUNCTION_ADDRESS : _FUNCTION_ADDRESS + len(data)]
                and not partial_write_applied
            ):
                partial_write_applied = write_bytes(address, data[: len(data) // 2])
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_entry_write)
        mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31})
        result = mutation_pass.apply(binary)
        binary.save()
    expect(partial_write_applied, f"entry trampoline was not partially written: {writes!r}")
    expect(result["blocks_moved"] == 0, result)
    expect(not mutation_pass.get_records(), "failed ARM32 relocation retained a mutation record")
    expect(target.read_bytes() == original, "partial entry write rollback changed the Mach-O A32 object")


@pytest.mark.integration
@pytest.mark.parametrize("validation_mode", ("reject", "raise"), ids=("reject", "raise"))
def test_macho_arm32_code_mobility_validation_failure_restores_full_object(
    tmp_path: Path, validation_mode: str
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    baselines: list[int] = []
    records: list[dict[str, Any]] = []

    def capture_structural_baseline(_binary: Binary, address: int) -> dict[str, Any]:
        baselines.append(address)
        return {"address": address}

    def validate_mutation(_binary: Binary, record: dict[str, Any]) -> SimpleNamespace:
        records.append(record)
        if validation_mode == "raise":
            raise RuntimeError("injected validation failure")
        return SimpleNamespace(passed=False)

    with Binary(target, writable=True) as binary:
        _analyze_fixture(binary)
        mutation_pass = CodeMobilityPass({"probability": 1.0, "max_blocks": 1, "seed": 31})
        mutation_pass._validation_manager = SimpleNamespace(
            capture_structural_baseline=capture_structural_baseline,
            validate_mutation=validate_mutation,
        )
        if validation_mode == "raise":
            with pytest.raises(RuntimeError, match="injected validation failure"):
                mutation_pass.apply(binary)
        else:
            result = mutation_pass.apply(binary)
            expect(result["blocks_moved"] == 0, result)
        binary.save()
    expect(len(baselines) == len(records) == 1, {"baselines": baselines, "records": records})
    expect(records[0]["metadata"]["structural_baseline"] == {"address": _FUNCTION_ADDRESS}, records[0])
    expect(not mutation_pass.get_records(), "rejected ARM32 relocation retained a mutation record")
    expect(target.read_bytes() == original, "validation failure changed the complete Mach-O A32 object")
