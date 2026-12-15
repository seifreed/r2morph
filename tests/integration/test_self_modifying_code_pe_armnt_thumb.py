"""Bounded runtime and rejection evidence for the PE ARMNT Thumb SMC pass."""

from __future__ import annotations

import hashlib
import shutil
import struct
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
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_rva

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "self_modifying_code_pe_armnt_thumb.exe"
_FIXTURE_SHA256 = "3a66a1c5f6233640910ef5e82583c5c673403e94bbaa3866f2e7c782b14dc32f"
_IMAGE_BASE = 0x400000
_IMAGE_SIZE = 0x5000
_TARGET_RVA = 0x1000
_TARGET_SIZE = 30
_TARGET_PAGE = _IMAGE_BASE + _TARGET_RVA
_CAVE_RVA = 0x3000
_IAT_RVA = 0x2030
_IMPORT_STUB = 0x500000
_STACK_BASE = 0x600000
_RETURN_ADDRESS = 0x700000
_PAGE_EXECUTE_READ = 0x20
_PAGE_EXECUTE_READWRITE = 0x40
_EXPECTED_VIRTUAL_PROTECT_CALLS = 2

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
)


def _execute_thumb_target(image_path: Path, argument: int, flags: int) -> dict[str, Any]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    image = image_path.read_bytes()
    for section in PEHandler(image_path).get_sections():
        section_start = int(section["virtual_address"])
        raw_start = int(section["offset"])
        raw_size = int(section["raw_size"])
        emulator.mem_write(
            _IMAGE_BASE + section_start,
            image[raw_start : raw_start + raw_size],
        )

    emulator.mem_map(_IMPORT_STUB, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_write(_IMPORT_STUB, bytes.fromhex("7047"))  # bx lr
    emulator.mem_write(
        _IMAGE_BASE + _IAT_RVA,
        struct.pack("<I", _IMPORT_STUB | 1),
    )
    emulator.mem_map(_STACK_BASE, 0x2000, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_ADDRESS, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_protect(
        _TARGET_PAGE,
        0x1000,
        unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC,
    )
    emulator.mem_protect(
        _IMAGE_BASE + _CAVE_RVA,
        0x1000,
        unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC,
    )

    virtual_protect_calls: list[tuple[int, int, int, int]] = []

    def virtual_protect_hook(uc: Any, address: int, _size: int, _data: Any) -> None:
        if address != _IMPORT_STUB:
            return
        args = (
            int(uc.reg_read(UC_ARM_REG_R0)),
            int(uc.reg_read(UC_ARM_REG_R1)),
            int(uc.reg_read(UC_ARM_REG_R2)),
            int(uc.reg_read(UC_ARM_REG_R3)),
        )
        virtual_protect_calls.append(args)
        page_address, size, protection, old_protection_pointer = args
        expect(page_address == _TARGET_PAGE, "VirtualProtect received an unexpected page address")
        expect(size == _TARGET_SIZE, "VirtualProtect received an unexpected function size")
        expect(
            protection in {_PAGE_EXECUTE_READ, _PAGE_EXECUTE_READWRITE},
            "VirtualProtect received an unexpected protection value",
        )
        old_protection = _PAGE_EXECUTE_READ if protection == _PAGE_EXECUTE_READWRITE else _PAGE_EXECUTE_READWRITE
        uc.mem_write(old_protection_pointer, struct.pack("<I", old_protection))
        page_permissions = (
            unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE | unicorn.UC_PROT_EXEC
            if protection == _PAGE_EXECUTE_READWRITE
            else unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC
        )
        uc.mem_protect(page_address, 0x1000, page_permissions)
        uc.reg_write(UC_ARM_REG_R0, 1)  # VirtualProtect returns TRUE.

    emulator.hook_add(unicorn.UC_HOOK_CODE, virtual_protect_hook)
    emulator.reg_write(UC_ARM_REG_CPSR, flags | 0x30)  # user mode, Thumb state
    for index, register in enumerate(_REGISTERS):
        emulator.reg_write(register, argument if index == 0 else 0x11000000 + index * 0x101)
    initial_stack = _STACK_BASE + 0x1FF0
    emulator.reg_write(UC_ARM_REG_SP, initial_stack)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_ADDRESS | 1)
    emulator.emu_start(_TARGET_PAGE | 1, _RETURN_ADDRESS, count=2000)

    code_page = next(region for region in emulator.mem_regions() if region[0] <= _TARGET_PAGE <= region[1])
    return {
        "registers": tuple(int(emulator.reg_read(register)) for register in _REGISTERS),
        "sp": int(emulator.reg_read(UC_ARM_REG_SP)),
        "lr": int(emulator.reg_read(UC_ARM_REG_LR)),
        "pc": int(emulator.reg_read(UC_ARM_REG_PC)),
        "cpsr": int(emulator.reg_read(UC_ARM_REG_CPSR)),
        "virtual_protect_calls": virtual_protect_calls,
        "target_bytes": bytes(emulator.mem_read(_TARGET_PAGE, _TARGET_SIZE)),
        "target_page_permissions": code_page[2],
        "initial_stack": initial_stack,
    }


@pytest.mark.integration
@pytest.mark.parametrize("flags", (0x00000000, 0x10000000, 0x20000000, 0x40000000, 0x80000000, 0xF0000000))
@pytest.mark.parametrize("argument", (0, 1, 20, 0x7FFFFFFF))
def test_pe_armnt_thumb_self_modification_preserves_execution_and_page_protection(
    tmp_path: Path,
    argument: int,
    flags: int,
) -> None:
    pristine = tmp_path / _FIXTURE.name
    expect(
        hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256,
        "The checked-in ARMNT PE fixture changed",
    )
    expect(
        PEHandler(_FIXTURE).get_fixed_armnt_virtual_protect_iat() == (_IMAGE_BASE, _IMAGE_SIZE, _IMAGE_BASE + _IAT_RVA),
        "The fixture does not contain a verified fixed-image VirtualProtect IAT",
    )
    shutil.copyfile(_FIXTURE, pristine)
    original = _execute_thumb_target(pristine, argument, flags)

    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
    with Binary(pristine, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)

    mutated = _execute_thumb_target(pristine, argument, flags)
    expect(result["functions_encrypted"] == 1, "The ARMNT target was not encrypted")
    expect(len(mutation_pass.get_records()) == 1, "The pass did not record exactly one mutation")
    expect(
        pe_rva(mutation_pass.get_records()[0].function_address, _IMAGE_BASE) == _TARGET_RVA,
        "The pass encrypted an unexpected function",
    )
    expect(mutated["registers"] == original["registers"], "Mutated execution changed ARM registers")
    expect(
        mutated["sp"] == original["sp"] == original["initial_stack"],
        "Mutated execution did not restore the stack pointer",
    )
    expect(
        mutated["lr"] == original["lr"] == _RETURN_ADDRESS | 1,
        "Mutated execution did not restore the link register",
    )
    expect(mutated["pc"] == original["pc"] == _RETURN_ADDRESS, "Mutated execution returned elsewhere")
    expect(mutated["cpsr"] == original["cpsr"], "Mutated execution changed condition/state flags")
    expect(mutated["target_bytes"] == original["target_bytes"], "Runtime code was not fully decrypted")
    expect(
        mutated["target_page_permissions"] == unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC,
        "Runtime code page protection was not restored",
    )
    expect(original["virtual_protect_calls"] == [], "Original code unexpectedly called VirtualProtect")
    calls = mutated["virtual_protect_calls"]
    expect(
        len(calls) == _EXPECTED_VIRTUAL_PROTECT_CALLS,
        "Expected one VirtualProtect call for each protection transition",
    )
    expect(
        calls[0][:3] == (_TARGET_PAGE, _TARGET_SIZE, _PAGE_EXECUTE_READWRITE),
        "The first VirtualProtect call did not request executable write access",
    )
    expect(
        calls[1][:3] == (_TARGET_PAGE, _TARGET_SIZE, _PAGE_EXECUTE_READ),
        "The second VirtualProtect call did not restore executable read access",
    )
    expect(
        calls[0][3] == mutated["initial_stack"] - 0x44,
        "The first VirtualProtect old-protection output pointer is incorrect",
    )
    expect(
        calls[1][3] == mutated["initial_stack"] - 0x40,
        "The second VirtualProtect old-protection output pointer is incorrect",
    )


def test_pe_armnt_thumb_rejects_machine_mismatch_without_changing_bytes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    image = bytearray(target.read_bytes())
    pe_offset = struct.unpack_from("<I", image, 0x3C)[0]
    struct.pack_into("<H", image, pe_offset + 4, 0x14C)  # Claim IMAGE_FILE_MACHINE_I386.
    target.write_bytes(image)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337}).apply(binary)

    expect(result["functions_encrypted"] == 0, "The pass accepted an unsupported machine type")
    expect(target.read_bytes() == before, "Unsupported machine rejection modified the PE bytes")


@pytest.mark.integration
def test_pe_armnt_thumb_probability_zero_is_a_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 0.0, "seed": 1337})
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["functions_encrypted"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero retained PE ARMNT mutation records")
    expect(target.read_bytes() == original, "probability-zero changed the full PE ARMNT image")


@pytest.mark.integration
@pytest.mark.parametrize("write_site", ("decryptor cave", "encrypted body", "entry branch"))
def test_pe_armnt_thumb_partial_writes_restore_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, write_site: str
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    write_indices = {
        "decryptor cave": 0,
        "encrypted body": 1,
        "entry branch": 2,
    }
    write_index = write_indices[write_site]
    partial_write_applied = False
    write_calls = 0

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        write_bytes = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal partial_write_applied, write_calls
            current_write_index = write_calls
            write_calls += 1
            if current_write_index == write_index and not partial_write_applied:
                partial_write_applied = True
                expect(len(data) > 1, f"{write_site} write too small for partial-write injection")
                expect(write_bytes(address, data[: len(data) // 2]), f"could not inject {write_site} write")
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        partial_write_applied,
        f"SelfModifyingCode did not attempt the {write_site} write at sequence index {write_index}: {result!r}",
    )
    expect(result["functions_encrypted"] == 0, result)
    expect(not mutation_pass.get_records(), "partial PE ARMNT write retained mutation records")
    expect(target.read_bytes() == original, f"partial {write_site} write changed the full PE ARMNT image")


@pytest.mark.integration
@pytest.mark.parametrize("validation_mode", ("reject", "raise"), ids=("reject", "raise"))
def test_pe_armnt_thumb_validation_failure_restores_full_image(tmp_path: Path, validation_mode: str) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validation_calls: list[dict[str, Any]] = []

    def validate(_binary: Binary, record: dict[str, Any]) -> SimpleNamespace:
        validation_calls.append(record)
        if validation_mode == "raise":
            raise RuntimeError("injected PE ARMNT validation failure")
        return SimpleNamespace(passed=False)

    mutation_pass = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
    mutation_pass.bind_runtime(validation_manager=SimpleNamespace(validate_mutation=validate))
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        if validation_mode == "raise":
            with pytest.raises(RuntimeError, match="injected PE ARMNT validation failure"):
                mutation_pass.apply(binary)
        else:
            result = mutation_pass.apply(binary)
            expect(result["functions_encrypted"] == 0, result)
        binary.save()

    expect(validation_calls, "PE ARMNT mutation did not reach validation")
    expect(not mutation_pass.get_records(), "validation failure retained PE ARMNT mutation records")
    expect(target.read_bytes() == original, "validation failure changed the full PE ARMNT image")
    expect(
        _execute_thumb_target(target, 20, 0xF0000000) == _execute_thumb_target(_FIXTURE, 20, 0xF0000000),
        "validation failure changed native-state emulation",
    )
