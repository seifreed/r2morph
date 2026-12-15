from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "anti_disassembly_macho_arm32_a32.o"
_FIXTURE_SHA256 = "83605d7336e3a21ede6bf501f19bc4bc16147da6e569f065daba9229f90f8fee"
_FUNCTION = {"addr": 0, "size": 16, "name": "_anti_disasm_a32_fixture"}
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
_STACK_SIZE = 0x1000
_PATCH_ADDRESS = 0
_ORIGINAL_BYTES = bytes.fromhex("00f020e300f020e3")
_PATCH_BYTES = bytes.fromhex("000000ea1eff2fe1")
_RETURN_ADDRESS = _CODE_BASE + 0xFFC
_REGISTERS = (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
)


def _prime_analysis(binary: Binary) -> None:
    binary.analyze("aaa")
    binary.r2.cmd("af @ 0")
    binary._functions_cache = [_FUNCTION.copy()]


def _run(code: bytes, value: int, nzcv: int) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x10)
    for register, initial_value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, initial_value)
    emulator.reg_write(UC_ARM_REG_R0, value)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_ADDRESS)
    emulator.emu_start(_CODE_BASE, _RETURN_ADDRESS, count=32)
    return (
        tuple(emulator.reg_read(register) for register in _REGISTERS),
        emulator.reg_read(UC_ARM_REG_CPSR),
        emulator.reg_read(UC_ARM_REG_PC),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@pytest.mark.integration
def test_macho_arm32_a32_anti_disassembly_preserves_full_state(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if str(section["name"]).endswith("__text"))
        text_bytes = binary.read_bytes(int(text["vaddr"]), int(text["size"]))
        before = [_run(text_bytes, value, flags) for value in (0, 1, 0x12345678, 0xFFFFFFFF) for flags in range(16)]
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        updated_text = binary.read_bytes(int(text["vaddr"]), int(text["size"]))
        support = mutation_pass.get_support()
        binary.save()

    updated_file = target.read_bytes()
    changed_offsets = {
        index for index, (old, new) in enumerate(zip(original_file, updated_file, strict=True)) if old != new
    }
    after = [_run(updated_text, value, flags) for value in (0, 1, 0x12345678, 0xFFFFFFFF) for flags in range(16)]
    expect(
        (architecture["format"], architecture["arch"], architecture["bits"], architecture["machine"])
        == ("MACH0", "arm", 32, "v7")
    )
    expect(support.supports("Mach-O", "arm"), support)
    expect(result["total_injections"] == 1 and len(records) == 1, result)
    expect(records[0]["start_address"] == _PATCH_ADDRESS)
    expect(records[0]["original_bytes"] == _ORIGINAL_BYTES.hex())
    expect(records[0]["mutated_bytes"] == _PATCH_BYTES.hex())
    expect(before == after, "the branch-over-decoy changed architectural state")
    expect([state[0][0] for state in after[::16]] == [3, 4, 0x1234567B, 2])
    expect(changed_offsets == set(range(int(text["paddr"]) + 1, int(text["paddr"]) + 8)))
    expect(len(original_file) == len(updated_file))


@pytest.mark.integration
def test_macho_arm32_a32_anti_disassembly_rejects_non_nop_bytes_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        expect(binary.write_bytes(_PATCH_ADDRESS + 4, bytes.fromhex("0330a0e1")))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        result = AntiDisassemblyPass({"probability": 1.0, "seed": 4}).apply(binary)
        binary.save()

    expect(result["total_injections"] == 0)
    expect(target.read_bytes() == before, "unsupported bytes were modified")


@pytest.mark.integration
def test_macho_arm32_a32_anti_disassembly_rejects_xref_into_decoy_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        binary.r2.cmd("s 0; ax 4")
        expect(binary.r2.cmdj("axtj @ 4"), "fixture must expose an incoming reference to the decoy")
        result = AntiDisassemblyPass({"probability": 1.0, "seed": 4}).apply(binary)
        binary.save()

    expect(result["total_injections"] == 0)
    expect(target.read_bytes() == before, "referenced decoy bytes were modified")


@pytest.mark.integration
def test_macho_arm32_a32_anti_disassembly_rejects_non_object_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    image = bytearray(target.read_bytes())
    image[12:16] = (2).to_bytes(4, "little")  # MH_EXECUTE
    target.write_bytes(image)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        expect(binary.r2.cmdj("ij")["core"]["type"] == "Executable file")
        result = AntiDisassemblyPass({"probability": 1.0, "seed": 4}).apply(binary)
        binary.save()

    expect(result["total_injections"] == 0)
    expect(target.read_bytes() == before, "non-object Mach-O bytes were modified")


@pytest.mark.integration
def test_macho_arm32_a32_anti_disassembly_probability_zero_is_full_object_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        real_write = binary.write_bytes

        def track_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", track_write)
        mutation_pass = AntiDisassemblyPass({"probability": 0.0, "max_injections": 1, "seed": 4})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_injections"] == 0 and not mutation_pass.get_records(), result)
    expect(not writes, f"probability-zero pass attempted writes: {writes!r}")
    expect(target.read_bytes() == original, "probability-zero pass changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_anti_disassembly_partial_write_restores_full_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    partial_writes: list[int] = []

    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        real_write = binary.write_bytes

        def inject_partial_write(address: int, data: bytes) -> bool:
            if address == _PATCH_ADDRESS and data == _PATCH_BYTES:
                partial_writes.append(address)
                expect(real_write(address, data[:4]), "could not inject a partial A32 patch write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", inject_partial_write)
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "fixture did not reach a partial branch-over-decoy write")
    expect(result["total_injections"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "partial-write rollback changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_anti_disassembly_validation_rejection_restores_full_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
    validations: list[dict[str, Any]] = []
    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda *_args: {},
        validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
    )

    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "anti-disassembly did not reach the rejecting validator")
    expect(result["total_injections"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validation rejection changed the complete Mach-O object")


@pytest.mark.integration
def test_macho_arm32_a32_anti_disassembly_validation_exception_restores_full_object(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})

    def fail_validation(*_args: Any) -> Any:
        raise RuntimeError("synthetic validation failure")

    mutation_pass._validation_manager = SimpleNamespace(
        capture_structural_baseline=lambda *_args: {},
        validate_mutation=fail_validation,
    )
    with Binary(target, writable=True) as binary:
        _prime_analysis(binary)
        with pytest.raises(RuntimeError, match="synthetic validation failure"):
            mutation_pass.apply(binary)
        expect(not mutation_pass.get_records(), "failed validation left an anti-disassembly record")
        expect(binary.read_bytes(_PATCH_ADDRESS, len(_ORIGINAL_BYTES)) == _ORIGINAL_BYTES)
        binary.save()

    expect(target.read_bytes() == original, "validator exception changed the complete Mach-O object")
