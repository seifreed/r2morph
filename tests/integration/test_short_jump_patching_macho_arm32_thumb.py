"""Bounded emulated evidence for Mach-O ARM32 Thumb branch widening."""

from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace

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
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "short_jump_patching_macho_arm32_thumb.o"
_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "short_jump_patching_macho_arm32_thumb.s"
_FIXTURE_SHA256 = "e686cf09fae3c1c4db72b41ba849f8c1f74009c59958da0ede50e3947e4f2c4f"
_SOURCE_SHA256 = "2f91928be60e5cb9e68ad5443431d75745dba5620e25fe08faf2f8b01a158a74"
_CODE_BASE = 0x100000
_CODE_SIZE = 0x1000
_STACK_BASE = 0x400000
_RETURN_BASE = 0x500000
_ENTRY = 0
_BRANCH = 4
_PATCH_SIZE = 6
_MACHO_ARM_BITS = 32
_MACHO_HEADER_SIZE = 28
_MACHO_SEGMENT_COMMAND = 1
_MACHO_SEGMENT_COMMAND_HEADER_SIZE = 56
_MACHO_SECTION_RELOCATION_COUNT_OFFSET = 52
_ORIGINAL_PATCH = bytes.fromhex("03d000bf00bf")
_MUTATED_PATCH = bytes.fromhex("01d100f002b8")
_THUMB_SYMBOL_DESC_OFFSET = 334
_THUMB_SYMBOL_SECTION_OFFSET = _THUMB_SYMBOL_DESC_OFFSET - 1
_THUMB_SYMBOL_ADDRESS_OFFSET = _THUMB_SYMBOL_DESC_OFFSET + 2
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
    UC_ARM_REG_CPSR,
    UC_ARM_REG_PC,
)


def _emulate(text: bytes, r0: int, nzcv: int) -> tuple[int, ...]:
    emulator = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB | unicorn.UC_MODE_LITTLE_ENDIAN)
    emulator.mem_map(_CODE_BASE, _CODE_SIZE, unicorn.UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE + _ENTRY, text)
    emulator.mem_map(_STACK_BASE, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_map(_RETURN_BASE, 0x1000, unicorn.UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x700
    initial_stack = bytes(range(64))
    emulator.mem_write(stack_start, initial_stack)
    emulator.reg_write(UC_ARM_REG_CPSR, (nzcv << 28) | 0x30)
    for register, value in zip(_REGISTERS[:13], range(0x11111111, 0x1111111E), strict=True):
        emulator.reg_write(register, value)
    emulator.reg_write(UC_ARM_REG_R0, r0)
    emulator.reg_write(UC_ARM_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(UC_ARM_REG_LR, _RETURN_BASE | 1)
    emulator.emu_start(_CODE_BASE + _ENTRY | 1, _RETURN_BASE, count=64)
    return (
        *tuple(emulator.reg_read(register) for register in _REGISTERS),
        int.from_bytes(emulator.mem_read(stack_start, len(initial_stack)), "little"),
    )


@pytest.mark.integration
def test_macho_arm32_thumb_short_jump_patch_preserves_execution_and_mode(tmp_path: Path) -> None:
    source = _SOURCE.read_bytes()
    original = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _SOURCE_SHA256, "fixture source digest changed")
    expect(hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256, "fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        section = next(item for item in binary.get_sections() if str(item["name"]).endswith("__text"))
        architecture = binary.get_arch_info()
        thumb_entries = ShortJumpPatchingPass._macho_arm32_thumb_functions(binary)
        text_start = int(section["vaddr"])
        text_size = int(section["size"])
        text_file_start = int(section["paddr"])
        before_text = binary.read_bytes(text_start, text_size)
        before = {(r0, flags): _emulate(before_text, r0, flags) for r0 in (0, 1, 0x12345678) for flags in range(16)}

        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        after_text = binary.read_bytes(text_start, text_size)
        after = {(r0, flags): _emulate(after_text, r0, flags) for r0 in (0, 1, 0x12345678) for flags in range(16)}
        mode_after = str(binary.r2.cmd("e asm.bits")).strip()
        binary.save()

    final = target.read_bytes()
    changed = {index for index, (old, new) in enumerate(zip(original, final, strict=True)) if old != new}
    patch_start = text_file_start + _BRANCH - text_start
    expected_changes = {
        index for index in range(patch_start, patch_start + _PATCH_SIZE) if original[index] != final[index]
    }
    checks = {
        "fixture is little-endian Mach-O ARMv7": architecture["format"] == "MACH0"
        and architecture["machine"] == "v7"
        and architecture["bits"] == _MACHO_ARM_BITS
        and architecture["endian"] == "little",
        "the fixture exposes exactly one symbol marked as Thumb": thumb_entries == [_ENTRY],
        "one verified conditional branch widens in place": result["total_patched"] == 1
        and len(records) == 1
        and records[0]["start_address"] == text_start + _BRANCH
        and records[0]["original_bytes"] == _ORIGINAL_PATCH.hex()
        and records[0]["mutated_bytes"] == _MUTATED_PATCH.hex(),
        "all GPRs, flags, stack, LR, PC and outputs match for 48 inputs": before == after
        and all(
            state[_REGISTERS.index(UC_ARM_REG_R1)] == (2 if r0 == 0 else 1) for (r0, _flags), state in after.items()
        ),
        "only the branch and two checked NOP halfwords changed": bool(changed) and changed == expected_changes,
        "the temporary radare2 Thumb mode is restored": mode_after == "32",
        "file size and layout remain unchanged": len(original) == len(final)
        and int(section["paddr"]) + text_size <= len(final),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_macho_arm32_thumb_short_jump_rejects_bad_slack_and_missing_thumb_marker(tmp_path: Path) -> None:
    bad_slack = tmp_path / "bad-slack.o"
    shutil.copyfile(_FIXTURE, bad_slack)
    with Binary(bad_slack, writable=True) as binary:
        section = next(item for item in binary.get_sections() if str(item["name"]).endswith("__text"))
        expect(binary.write_bytes(int(section["vaddr"]) + 8, bytes.fromhex("0020")))
        binary.save()
    slack_before = bad_slack.read_bytes()
    with Binary(bad_slack, writable=True) as binary:
        result = ShortJumpPatchingPass({"probability": 1.0}).apply(binary)
        binary.save()
    expect(result["total_patched"] == 0 and bad_slack.read_bytes() == slack_before)

    unmarked = tmp_path / "unmarked.o"
    image = bytearray(_FIXTURE.read_bytes())
    expect(image[_THUMB_SYMBOL_DESC_OFFSET : _THUMB_SYMBOL_DESC_OFFSET + 2] == b"\x08\0")
    image[_THUMB_SYMBOL_DESC_OFFSET : _THUMB_SYMBOL_DESC_OFFSET + 2] = b"\0\0"
    unmarked.write_bytes(image)
    marker_before = unmarked.read_bytes()
    with Binary(unmarked, writable=True) as binary:
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [])
        result = ShortJumpPatchingPass({"probability": 1.0}).apply(binary)
        binary.save()
    expect(result["total_patched"] == 0 and unmarked.read_bytes() == marker_before)

    for name, offset, replacement in (
        ("other-section", _THUMB_SYMBOL_SECTION_OFFSET, b"\x02"),
        ("outside-text", _THUMB_SYMBOL_ADDRESS_OFFSET, b"\x00\x10\x00\x00"),
    ):
        invalid_symbol = tmp_path / f"{name}.o"
        image = bytearray(_FIXTURE.read_bytes())
        image[offset : offset + len(replacement)] = replacement
        invalid_symbol.write_bytes(image)
        invalid_before = invalid_symbol.read_bytes()
        with Binary(invalid_symbol, writable=True) as binary:
            expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [])
            result = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207}).apply(binary)
            binary.save()
        expect(result["total_patched"] == 0 and invalid_symbol.read_bytes() == invalid_before)


@pytest.mark.integration
def test_macho_arm32_thumb_short_jump_rejects_relocated_sections_without_writes(tmp_path: Path) -> None:
    target = tmp_path / "relocated.o"
    image = bytearray(_FIXTURE.read_bytes())
    command_offset = _MACHO_HEADER_SIZE
    command_count = int.from_bytes(image[16:20], "little")
    section_relocation_offset = None
    for _ in range(command_count):
        command = int.from_bytes(image[command_offset : command_offset + 4], "little")
        command_size = int.from_bytes(image[command_offset + 4 : command_offset + 8], "little")
        if command == _MACHO_SEGMENT_COMMAND:
            section_count = int.from_bytes(image[command_offset + 48 : command_offset + 52], "little")
            if section_count:
                section_relocation_offset = (
                    command_offset + _MACHO_SEGMENT_COMMAND_HEADER_SIZE + _MACHO_SECTION_RELOCATION_COUNT_OFFSET
                )
                break
        command_offset += command_size
    expect(section_relocation_offset is not None, "fixture must contain a Mach-O section")
    struct.pack_into("<I", image, section_relocation_offset, 1)
    target.write_bytes(image)
    relocated_before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [])
        result = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()

    expect(result["total_patched"] == 0 and target.read_bytes() == relocated_before)


@pytest.mark.integration
def test_macho_arm32_thumb_parser_rejects_commands_outside_declared_size(tmp_path: Path) -> None:
    target = tmp_path / "truncated-load-commands.o"
    image = bytearray(_FIXTURE.read_bytes())
    declared_size = int.from_bytes(image[20:24], "little")
    image[20:24] = (declared_size - 1).to_bytes(4, "little")
    target.write_bytes(image)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [])
        result = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207}).apply(binary)
        binary.save()

    expect(result["total_patched"] == 0 and target.read_bytes() == before)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("header_offset", "header_value"),
    ((4, 7), (8, 3)),
    ids=("wrong-cpu-type", "wrong-cpu-subtype"),
)
def test_macho_arm32_thumb_parser_rejects_header_architecture_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    header_offset: int,
    header_value: int,
) -> None:
    target = tmp_path / "wrong-arm-header.o"
    image = bytearray(_FIXTURE.read_bytes())
    image[header_offset : header_offset + 4] = header_value.to_bytes(4, "little")
    target.write_bytes(image)

    with Binary(target) as binary:
        # Simulate stale/inconsistent disassembler metadata: the on-disk header
        # must independently agree with the reported ARMv7 architecture.
        monkeypatch.setattr(
            binary,
            "get_arch_info",
            lambda: {
                "format": "MACH0",
                "arch": "arm",
                "bits": 32,
                "endian": "little",
                "machine": "v7",
            },
        )
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [])


@pytest.mark.integration
def test_macho_arm32_thumb_only_processes_thumb_marked_function_entries() -> None:
    class MixedModeBinary:
        r2 = None

        @staticmethod
        def get_functions() -> list[dict[str, int]]:
            return [{"addr": 0x100}, {"addr": 0x200}]

    processed: list[int] = []
    mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})
    mutation_pass._ensure_analyzed = lambda _binary: None
    mutation_pass._get_blocks = lambda _binary, function: processed.append(function["addr"]) or []

    result = mutation_pass._apply_with_mode(MixedModeBinary(), [0x200])

    expect(processed == [0x200], "non-Thumb function was included in Thumb-mode mutation")
    expect(result["total_functions"] == 1, f"Unexpected function set: {result!r}")


@pytest.mark.integration
def test_macho_arm32_thumb_probability_zero_is_full_image_noop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "probability-zero.o"
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    writes: list[tuple[int, bytes]] = []
    mutation_pass = ShortJumpPatchingPass({"probability": 0.0, "seed": 20261207})

    with Binary(target, writable=True) as binary:
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [_ENTRY])
        original_write = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [_ENTRY])
        result = mutation_pass.apply(binary)
        mode_after = str(binary.r2.cmd("e asm.bits")).strip()
        binary.save()

    expect(result["total_patched"] == 0, f"probability=0 patched the Mach-O ARM32 Thumb object: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O ARM32 Thumb mutation records")
    expect(not writes, f"probability=0 attempted Mach-O ARM32 Thumb writes: {writes!r}")
    expect(target.read_bytes() == original, "probability=0 changed the full Mach-O ARM32 Thumb object")
    expect(mode_after == "32", f"temporary radare2 Thumb mode was not restored: {mode_after!r}")


@pytest.mark.integration
def test_macho_arm32_thumb_rejects_bad_slack_without_writes_and_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "bad-slack-no-writes.o"
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        section = next(item for item in binary.get_sections() if str(item["name"]).endswith("__text"))
        text_start = int(section["vaddr"])
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [_ENTRY])
        expect(binary.write_bytes(text_start + 8, bytes.fromhex("0020")))
        binary.save()
    before = target.read_bytes()
    writes: list[tuple[int, bytes]] = []
    mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})

    with Binary(target, writable=True) as binary:
        section = next(item for item in binary.get_sections() if str(item["name"]).endswith("__text"))
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [_ENTRY])
        expect(
            binary.read_bytes(int(section["vaddr"]) + _BRANCH, 2) == _ORIGINAL_PATCH[:2],
            "bad-slack fixture lost its Thumb branch candidate",
        )
        original_write = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [_ENTRY])
        result = mutation_pass.apply(binary)
        mode_after = str(binary.r2.cmd("e asm.bits")).strip()
        binary.save()

    expect(result["total_patched"] == 0, f"unsafe-slack branch was patched: {result!r}")
    expect(not mutation_pass.get_records(), "bad-slack rejection retained Mach-O ARM32 Thumb records")
    expect(not writes, f"bad-slack rejection attempted writes: {writes!r}")
    expect(target.read_bytes() == before, "bad-slack rejection changed the full Mach-O ARM32 Thumb object")
    expect(mode_after == "32", f"temporary radare2 Thumb mode was not restored: {mode_after!r}")


@pytest.mark.integration
def test_macho_arm32_thumb_partial_write_restores_full_image_and_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "partial-write.o"
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    partial_addresses: set[int] = set()
    mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})

    with Binary(target, writable=True) as binary:
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [_ENTRY])
        section = next(item for item in binary.get_sections() if str(item["name"]).endswith("__text"))
        text_start = int(section["vaddr"])
        branch_address = text_start + _BRANCH
        original_patch = binary.read_bytes(branch_address, _PATCH_SIZE)
        expect(original_patch == _ORIGINAL_PATCH, "fixture branch bytes differ from the pinned Thumb patch")
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if address == branch_address and data != original_patch:
                partial_addresses.add(address)
                expect(data == _MUTATED_PATCH, "ShortJumpPatching produced unexpected Thumb replacement bytes")
                expect(data[:2] != original_patch[:2], "injected partial write would not alter the fixture")
                expect(original_write(address, data[:2]), "could not inject the partial Thumb patch write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        mode_after = str(binary.r2.cmd("e asm.bits")).strip()
        binary.save()

    expect(partial_addresses == {branch_address}, "fixture did not reach the injected partial Thumb write")
    expect(result["total_patched"] == 0, f"partial Thumb patch was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained Mach-O ARM32 Thumb records")
    expect(target.read_bytes() == original, "partial Thumb patch did not restore the full object")
    expect(mode_after == "32", f"temporary radare2 Thumb mode was not restored: {mode_after!r}")


@pytest.mark.integration
def test_macho_arm32_thumb_validator_rejection_restores_full_image_and_records(tmp_path: Path) -> None:
    target = tmp_path / "validator-rejection.o"
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validations: list[dict[str, object]] = []
    mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})

    class RejectValidation:
        @staticmethod
        def capture_structural_baseline(*_args: object) -> dict[str, object]:
            return {}

        @staticmethod
        def validate_mutation(_binary: Binary, record: dict[str, object]) -> SimpleNamespace:
            validations.append(record)
            return SimpleNamespace(passed=False)

    with Binary(target, writable=True) as binary:
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [_ENTRY])
        mutation_pass.bind_runtime(validation_manager=RejectValidation())
        result = mutation_pass.apply(binary)
        mode_after = str(binary.r2.cmd("e asm.bits")).strip()
        binary.save()

    expect(len(validations) == 1, "validator did not inspect the single Mach-O ARM32 Thumb mutation")
    expect(validations[0]["start_address"] == _BRANCH, validations)
    expect(result["total_patched"] == 0, f"validator-rejected Thumb mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained Mach-O ARM32 Thumb records")
    expect(target.read_bytes() == original, "validator rejection changed the full Mach-O ARM32 Thumb object")
    expect(mode_after == "32", f"temporary radare2 Thumb mode was not restored: {mode_after!r}")


@pytest.mark.integration
def test_macho_arm32_thumb_validator_exception_restores_full_image_and_records(tmp_path: Path) -> None:
    target = tmp_path / "validator-exception.o"
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()
    validations: list[dict[str, object]] = []
    mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 20261207})

    def fail_validation(_binary: Binary, record: dict[str, object]) -> SimpleNamespace:
        validations.append(record)
        raise RuntimeError("injected Mach-O ARM32 Thumb validation failure")

    with Binary(target, writable=True) as binary:
        expect(ShortJumpPatchingPass._macho_arm32_thumb_functions(binary) == [_ENTRY])
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=fail_validation,
            )
        )
        with pytest.raises(RuntimeError, match="injected Mach-O ARM32 Thumb validation failure"):
            mutation_pass.apply(binary)
        mode_after = str(binary.r2.cmd("e asm.bits")).strip()
        binary.save()

    expect(len(validations) == 1, "validator exception did not abort after one Thumb mutation")
    expect(validations[0]["start_address"] == _BRANCH, validations)
    expect(not mutation_pass.get_records(), "validator exception retained Mach-O ARM32 Thumb records")
    expect(target.read_bytes() == original, "validator exception changed the full Mach-O ARM32 Thumb object")
    expect(mode_after == "32", f"temporary radare2 Thumb mode was not restored: {mode_after!r}")
