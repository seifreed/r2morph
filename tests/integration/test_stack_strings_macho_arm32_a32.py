"""Bounded Mach-O ARMv7 A32 StackStrings proof for fixed preload images."""

from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_SP

from r2morph.core.binary import Binary
from r2morph.mutations import stack_strings
from r2morph.mutations.stack_strings import (
    EncodingScheme,
    StackStringsPass,
    _arm32_literal_pointer_address,
    _is_a32_direct_bl,
)
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm32_stack_strings"
_FIXTURE_SHA256 = "83deb6bc556710cd0709994a7e095e601d6a9dfd427f16c5cbe5a43dfd2d7d39"
_MACH0_HEADER_SIZE = 28
_MACH0_FILETYPE_OFFSET = 12
_REFERENCE_ADDRESS = 12
_MACH0_LC_SEGMENT = 1
_MACH0_SEGMENT_COMMAND_SIZE = 56
_MACH0_SECTION_SIZE = 68
_MACH0_SECTION_RELOCATION_COUNT_OFFSET = 52
_ARM32_BITS = 32
_ARM32_WORD_SIZE_BYTES = 4
_LITERAL_POOL_ADDRESS = 0x24
_IMAGE_SIZE = 0x10000
_STACK_BASE = 0x70000000
_INITIAL_SP = _STACK_BASE + 0x8000
_RETURN_SENTINEL = 0x500000
_INITIAL_R4 = 0x12345678
_INITIAL_CPSR = 0xA0000010
_STRING = b"stack-string-macho-arm32"


def _emulate(image: bytes, sections: list[dict[str, Any]]) -> tuple[int, int, int, int, int]:
    emulator: Any = unicorn.Uc(
        unicorn.UC_ARCH_ARM,
        unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
    )
    emulator.mem_map(0, _IMAGE_SIZE, unicorn.UC_PROT_ALL)
    for section in sections:
        file_offset = int(section["paddr"])
        address = int(section["vaddr"])
        size = int(section["size"])
        emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_STACK_BASE, 0x10000, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_SENTINEL, 0x1000, unicorn.UC_PROT_ALL)
    emulator.reg_write(UC_ARM_REG_CPSR, _INITIAL_CPSR)
    emulator.reg_write(UC_ARM_REG_SP, _INITIAL_SP)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_SENTINEL)
    emulator.reg_write(UC_ARM_REG_R4, _INITIAL_R4)
    emulator.emu_start(0, _RETURN_SENTINEL, count=10000)
    return tuple(
        emulator.reg_read(register)
        for register in (UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_R4, UC_ARM_REG_CPSR)
    )


def test_macho_arm32_a32_recognizer_rejects_thumb_encodings() -> None:
    a32_literal = {
        "type": "load",
        "size": _ARM32_WORD_SIZE_BYTES,
        "refptr": _ARM32_WORD_SIZE_BYTES,
        "opcode": "ldr r0, [pc, 0x10]",
        "bytes": "10009fe5",
        "ptr": _LITERAL_POOL_ADDRESS,
    }
    thumb_literal = dict(a32_literal, bytes="dff80c00")
    a32_bl = {"type": "call", "size": _ARM32_WORD_SIZE_BYTES, "bytes": "010000eb"}
    thumb_bl = dict(a32_bl, bytes="00f800f0")

    expect(_arm32_literal_pointer_address(a32_literal) == _LITERAL_POOL_ADDRESS)
    expect(_arm32_literal_pointer_address(thumb_literal) is None)
    expect(_is_a32_direct_bl(a32_bl))
    expect(not _is_a32_direct_bl(thumb_bl))


@pytest.mark.integration
@pytest.mark.parametrize("encoding", (EncodingScheme.XOR_SINGLE, EncodingScheme.ADD_SHIFT))
def test_macho_arm32_a32_stack_strings_rewrites_and_preserves_abi_observables(
    tmp_path: Path,
    encoding: EncodingScheme,
) -> None:
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256, "Mach-O ARM32 fixture changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        text = next(section for section in sections if section["name"].endswith(".__text"))
        cave = next(section for section in sections if section["name"].endswith(".__cave"))
        cstring = next(section for section in sections if section["name"].endswith(".__cstring"))
        before = _emulate(original_image, sections)
        mutation_pass = StackStringsPass(
            {"probability": 1.0, "seed": 20261207, "encoding": encoding, "interleave_junk": False}
        )
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        binary.save()

    after_image = target.read_bytes()
    after = _emulate(after_image, sections)
    changed = {offset for offset, (old, new) in enumerate(zip(original_image, after_image, strict=True)) if old != new}
    section_ranges = tuple(
        (int(section["paddr"]), int(section["paddr"]) + int(section["size"])) for section in (text, cave, cstring)
    )

    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    checks = {
        "target is little-endian Mach-O ARMv7 A32": architecture.get("format") == "MACH0"
        and architecture.get("arch") == "arm"
        and architecture.get("bits") == _ARM32_BITS
        and architecture.get("machine") == "v7"
        and architecture.get("endian") == "little",
        "one LDR literal plus direct BL reference was transformed": result["strings_transformed"] == 1
        and result["mutations_applied"] == 1
        and len(records) == 1
        and records[0]["start_address"] == _REFERENCE_ADDRESS
        and records[0]["metadata"]["cave_address"] % _ARM32_WORD_SIZE_BYTES == 0,
        "writes remain in text, executable cave, or cstring section": bool(changed)
        and all(any(start <= offset < end for start, end in section_ranges) for offset in changed),
        "the cleartext is removed without resizing the Mach-O": _STRING not in after_image
        and len(after_image) == len(original_image),
        "return value and callee-saved machine state match under Unicorn": before[0] == after[0] == ord("s") + 1
        and before[1] == after[1] == _INITIAL_SP
        and before[3:] == after[3:]
        and after[2] == _RETURN_SENTINEL,
        "fixed preload identity is preserved": reopened_architecture.get("format") == "MACH0"
        and reopened_architecture.get("bits") == _ARM32_BITS,
    }
    expect(all(checks.values()), checks)


@pytest.mark.integration
@pytest.mark.parametrize("encoding", (EncodingScheme.PLAIN, EncodingScheme.XOR_ROLLING))
def test_macho_arm32_a32_unsupported_encodings_are_rejected_without_writes(
    tmp_path: Path,
    encoding: EncodingScheme,
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = StackStringsPass(
            {"probability": 1.0, "seed": 20261207, "encoding": encoding, "interleave_junk": False}
        ).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0 and target.read_bytes() == original, result)


@pytest.mark.integration
@pytest.mark.parametrize("unsupported_layout", ("mh_object", "mh_execute", "section_relocations"))
def test_macho_arm32_relocatable_or_non_preload_images_are_rejected_without_writes(
    tmp_path: Path,
    unsupported_layout: str,
) -> None:
    target = tmp_path / _FIXTURE.name
    image = bytearray(_FIXTURE.read_bytes())
    if unsupported_layout == "mh_object":
        struct.pack_into("<I", image, _MACH0_FILETYPE_OFFSET, 1)
    elif unsupported_layout == "mh_execute":
        struct.pack_into("<I", image, _MACH0_FILETYPE_OFFSET, 2)
    else:
        first_command = _MACH0_HEADER_SIZE
        command, command_size = struct.unpack_from("<2I", image, first_command)
        expect(command == _MACH0_LC_SEGMENT and command_size >= _MACH0_SEGMENT_COMMAND_SIZE)
        section_count = struct.unpack_from("<I", image, first_command + 48)[0]
        expect(section_count > 0)
        first_section = first_command + _MACH0_SEGMENT_COMMAND_SIZE
        relocation_count = first_section + _MACH0_SECTION_RELOCATION_COUNT_OFFSET
        struct.pack_into("<I", image, relocation_count, 1)
    target.write_bytes(image)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        result = StackStringsPass(
            {"probability": 1.0, "seed": 20261207, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        ).apply(binary)
        binary.save()

    expect(result["transformation_status"] == "unsupported-target" and target.read_bytes() == original, result)


@pytest.mark.integration
def test_macho_arm32_a32_stack_strings_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    monkeypatch.setattr(stack_strings.random, "random", lambda: 0.0)
    mutation_pass = StackStringsPass(
        {"probability": 0.0, "seed": 20261207, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["strings_found"] == 1 and result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records() and target.read_bytes() == original, "probability zero changed the image")


@pytest.mark.integration
def test_macho_arm32_a32_stack_strings_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    writes: list[tuple[int, bytes]] = []
    partial_write_index = 3
    minimum_rollback_writes = 5

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        real_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            writes.append((address, bytes(data)))
            if len(writes) == partial_write_index:
                expect(len(data) > 1, "expected a multi-byte stack-string patch")
                expect(real_write(address, data[:1]), "could not inject a partial stack-string write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = StackStringsPass(
            {"probability": 1.0, "seed": 20261207, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        len(writes) >= minimum_rollback_writes,
        f"partial-write rollback did not restore all attempted ranges: {writes!r}",
    )
    expect(result["strings_transformed"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "partial-write rollback changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_arm32_a32_stack_strings_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validations: list[dict[str, Any]] = []

    def reject_mutation(_binary: Any, record: dict[str, Any]) -> Any:
        validations.append(record)
        return SimpleNamespace(passed=False)

    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 20261207, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    mutation_pass.bind_runtime(validation_manager=SimpleNamespace(validate_mutation=reject_mutation))
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(len(validations) == 1, validations)
    expect(result["strings_transformed"] == 0 and not mutation_pass.get_records(), result)
    expect(target.read_bytes() == original, "validation rejection changed the complete Mach-O image")


@pytest.mark.integration
def test_macho_arm32_a32_stack_strings_validation_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 20261207, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> Any:
        raise LookupError("injected Mach-O ARM32 stack-string validation failure")

    mutation_pass.bind_runtime(validation_manager=SimpleNamespace(validate_mutation=fail_validation))
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(LookupError, match="injected Mach-O ARM32 stack-string validation failure"):
            mutation_pass.apply(binary)
        binary.save()

    expect(not mutation_pass.get_records(), "validation exception retained a provisional stack-string record")
    expect(target.read_bytes() == original, "validation exception changed the complete Mach-O image")
