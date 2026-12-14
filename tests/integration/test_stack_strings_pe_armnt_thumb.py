"""Bounded PE32 ARMNT Thumb stack-string evidence, verified with Unicorn."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_SP

from r2morph.core.binary import Binary
from r2morph.mutations.stack_strings import EncodingScheme, StackStringsPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from tests.utils.assertions import expect
from tests.utils.pe_addressing import pe_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_armnt_stack_strings_thumb.exe"
_FIXTURE_SHA256 = "91583206157dd9e6026c9a0af3642d07067c9cf61de470af2aa748f14892d5fb"
_IMAGE_BASE = 0x400000
_IMAGE_SIZE = 0x10000
_STACK_BASE = 0x70000000
_RETURN_SENTINEL = 0x500000
_STRING = b"stack-string-pe-thumb"
_ARMNT_MACHINE = 0x1C4
_THUMB_ARCH_BITS = 16
_THUMB_HALFWORD_BYTES = 2
_INITIAL_CPSR = 0xA0000030
_INITIAL_R4 = 0x12345678


def _emulate(image: bytes, sections: list[dict[str, Any]]) -> tuple[int, int, int, int, int]:
    emulator: Any = unicorn.Uc(
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    for section in sections:
        if section.get("name") not in {".text", ".rdata", ".cave"}:
            continue
        file_offset = int(section["paddr"])
        address = pe_va(int(section["vaddr"]), _IMAGE_BASE)
        size = int(section["size"])
        emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_STACK_BASE, 0x10000, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_SENTINEL, 0x1000, unicorn.UC_PROT_ALL)
    initial_sp = _STACK_BASE + 0x8000
    # Select the Thumb/user register bank before seeding SP and LR.
    emulator.reg_write(UC_ARM_REG_CPSR, _INITIAL_CPSR)
    emulator.reg_write(UC_ARM_REG_SP, initial_sp)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL | 1)
    emulator.reg_write(UC_ARM_REG_R4, _INITIAL_R4)
    emulator.emu_start(_IMAGE_BASE + 0x1001, _RETURN_SENTINEL, count=10000)
    return tuple(
        emulator.reg_read(register)
        for register in (UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_R4, UC_ARM_REG_CPSR)
    )


@pytest.mark.integration
@pytest.mark.parametrize("encoding", (EncodingScheme.XOR_SINGLE, EncodingScheme.ADD_SHIFT))
def test_pe_armnt_thumb_stack_strings_mutates_and_preserves_execution(
    tmp_path: Path,
    encoding: EncodingScheme,
) -> None:
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256, "PE ARMNT Thumb fixture changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    header_before = read_pe_header(target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
        rdata = next(section for section in sections if section.get("name") == ".rdata")
        cave = next(section for section in sections if section.get("name") == ".cave")
        before = _emulate(original_image, sections)
        mutation_pass = StackStringsPass(
            {"probability": 1.0, "seed": 20261206, "encoding": encoding, "interleave_junk": False}
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    mutated_image = target.read_bytes()
    after = _emulate(mutated_image, sections)
    changed = {
        offset for offset, (old, new) in enumerate(zip(original_image, mutated_image, strict=True)) if old != new
    }
    text_range = (int(text["paddr"]), int(text["paddr"]) + int(text["size"]))
    rdata_range = (int(rdata["paddr"]), int(rdata["paddr"]) + int(rdata["size"]))
    cave_range = (int(cave["paddr"]), int(cave["paddr"]) + int(cave["size"]))

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    checks = {
        "pinned PE32 ARMNT Thumb target": header_before is not None
        and header_before["machine"] == _ARMNT_MACHINE
        and architecture.get("format") == "PE32"
        and architecture.get("bits") == _THUMB_ARCH_BITS
        and architecture.get("endian") == "little",
        "one real stack-string rewrite": result["strings_transformed"] == 1
        and result["mutations_applied"] == 1
        and len(records) == 1,
        "writes remain inside text, original string, and executable cave": bool(changed)
        and all(
            text_range[0] <= offset < text_range[1]
            or rdata_range[0] <= offset < rdata_range[1]
            or cave_range[0] <= offset < cave_range[1]
            for offset in changed
        ),
        "cleartext is removed from the on-disk image": _STRING not in mutated_image,
        # LR is caller-saved under AAPCS and contains the BL return address in
        # the baseline; the rewritten call bridge preserves the entry LR instead.
        "emulated result and ABI-preserved machine state match": before[0:2] == after[0:2]
        and before[3:] == after[3:]
        and before[0] == ord("s") + 1
        and before[1] == _STACK_BASE + 0x8000
        and after[2] == (_RETURN_SENTINEL | 1)
        and before[3] == _INITIAL_R4,
        "PE header and ARMNT identity remain stable": len(mutated_image) == len(original_image)
        and read_pe_header(target) == header_before
        and reopened_architecture.get("format") == "PE32"
        and read_pe_header(target)["machine"] == _ARMNT_MACHINE,
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
def test_pe_armnt_thumb_unsupported_encoding_is_rejected_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = StackStringsPass({"probability": 1.0, "seed": 20261206, "encoding": EncodingScheme.XOR_ROLLING}).apply(
            binary
        )
        binary.save()

    expect(result["mutations_applied"] == 0 and target.read_bytes() == before, result)


@pytest.mark.integration
def test_pe_armnt_thumb_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = StackStringsPass(
            {"probability": 0.0, "seed": 20261206, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero run retained stack-string records")
    expect(target.read_bytes() == before, "probability-zero run changed the complete PE image")


@pytest.mark.integration
def test_pe_armnt_thumb_partial_write_restores_full_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    write = Binary.write_bytes
    injected = False

    def partial_write(binary: Binary, address: int, data: bytes) -> bool:
        nonlocal injected
        previous = binary.read_bytes(address, len(data))
        if not injected and data != previous:
            injected = True
            expect(write(binary, address, data[:1]), "injected partial write did not modify the target")
            return False
        return write(binary, address, data)

    monkeypatch.setattr(Binary, "write_bytes", partial_write)
    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 20261206, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(injected, "stack-string rewrite did not reach the partial-write injection")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained stack-string records")
    expect(target.read_bytes() == before, "partial-write rollback changed the complete PE image")


@pytest.mark.integration
def test_pe_armnt_thumb_validator_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def reject_validation(_binary: Any, record: dict[str, Any]) -> Any:
        validations.append(record)
        return SimpleNamespace(passed=False)

    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 20261206, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    mutation_pass._validation_manager = SimpleNamespace(validate_mutation=reject_validation)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(bool(validations), "validator did not inspect the ARMNT stack-string mutation")
    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained stack-string records")
    expect(target.read_bytes() == before, "validator rejection changed the complete PE image")


@pytest.mark.integration
def test_pe_armnt_thumb_validator_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def fail_validation(_binary: Any, record: dict[str, Any]) -> None:
        validations.append(record)
        raise OSError("injected validation failure")

    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 20261206, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(validate_mutation=fail_validation),
        rollback_policy="fail-fast",
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(bool(validations), "validator did not inspect the ARMNT stack-string mutation")
    expect(not mutation_pass.get_records(), "validator exception retained stack-string records")
    expect(target.read_bytes() == before, "validator exception changed the complete PE image")


@pytest.mark.integration
def test_pe_armnt_thumb_unaligned_caller_stack_is_rejected_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        entry = 0x1000
        unaligned_push = binary.assemble("push {lr}", function_addr=entry)
        expect(len(unaligned_push) == _THUMB_HALFWORD_BYTES)
        expect(binary.write_bytes(entry, unaligned_push))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = StackStringsPass({"probability": 1.0, "seed": 20261206, "encoding": EncodingScheme.XOR_SINGLE}).apply(
            binary
        )
        binary.save()

    expect(result["mutations_applied"] == 0 and target.read_bytes() == before, result)
