"""Object-only evidence for ShortJumpPatching on Mach-O i386."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_EIP,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
)

from r2morph.core.binary import Binary
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_x86_short_jump_patching.o"
_FIXTURE_SHA256 = "a4b4bbb4bfd4f7c6acac36b98f293a62f8dadcb70bc907e48f7eb26d54e74ee6"
_ARCHITECTURE = ("x86", 32, "MACH0", "386")
_CODE_BASE = 0x1000
_STACK_BASE = 0x3000
_INITIAL_ESP_OFFSET = 0x800
_INITIAL_EFLAGS = 0xCD5
_OBSERVED_FLAGS = 0x8D5  # CF, PF, AF, ZF, SF, and OF are preserved by both paths.
_FLAG_BITS = (0, 2, 4, 6, 7, 11)
_SEED = 1337
_PATCH_SIZE = 9
_PARTIAL_WRITE_SIZE = 2
_FLAG_COMBINATIONS = tuple(
    2 | sum(((combination >> index) & 1) << bit for index, bit in enumerate(_FLAG_BITS))
    for combination in range(1 << len(_FLAG_BITS))
)


def _architecture(binary: Binary) -> tuple[Any, Any, Any, Any]:
    info = binary.get_arch_info()
    return info["arch"], info["bits"], info["format"], info["machine"]


def _execute_function(code: bytes, ecx: int, flags: int = _INITIAL_EFLAGS) -> tuple[Any, ...]:
    emulator: Any = unicorn.Uc(  # type: ignore[attr-defined, no-untyped-call]
        unicorn.UC_ARCH_X86,
        unicorn.UC_MODE_32,
    )
    emulator.mem_map(_CODE_BASE, 0x1000)
    emulator.mem_map(_STACK_BASE, 0x1000)
    emulator.mem_write(_CODE_BASE, code)
    initial_esp = _STACK_BASE + _INITIAL_ESP_OFFSET - 4
    return_address = _CODE_BASE + len(code)
    emulator.mem_write(initial_esp, return_address.to_bytes(4, "little"))
    emulator.reg_write(UC_X86_REG_EAX, 0xA5A5A5A5)
    emulator.reg_write(UC_X86_REG_EBX, 0xB6B6B6B6)
    emulator.reg_write(UC_X86_REG_ECX, ecx)
    emulator.reg_write(UC_X86_REG_EDX, 0xC7C7C7C7)
    emulator.reg_write(UC_X86_REG_ESI, 0xD8D8D8D8)
    emulator.reg_write(UC_X86_REG_EDI, 0xE9E9E9E9)
    emulator.reg_write(UC_X86_REG_EBP, 0xFAFAFAFA)
    emulator.reg_write(UC_X86_REG_ESP, initial_esp)
    emulator.reg_write(UC_X86_REG_EFLAGS, flags)
    emulator.emu_start(_CODE_BASE, return_address, count=32)
    return (
        emulator.reg_read(UC_X86_REG_EAX),
        emulator.reg_read(UC_X86_REG_EBX),
        emulator.reg_read(UC_X86_REG_ECX),
        emulator.reg_read(UC_X86_REG_EDX),
        emulator.reg_read(UC_X86_REG_ESI),
        emulator.reg_read(UC_X86_REG_EDI),
        emulator.reg_read(UC_X86_REG_EBP),
        emulator.reg_read(UC_X86_REG_ESP),
        emulator.reg_read(UC_X86_REG_EIP),
        emulator.reg_read(UC_X86_REG_EFLAGS) & _OBSERVED_FLAGS,
        bytes(emulator.mem_read(_STACK_BASE, 0x1000)),
    )


@pytest.mark.integration
def test_macho_x86_short_jump_patching_preserves_count_zero_branch(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = text["paddr"]
        text_address = text["vaddr"]
        architecture = _architecture(binary)
        # radare2 does not discover object-file functions consistently.
        binary.r2.cmd(f"af @ {text_address}")
        binary._functions_cache = None
        functions = binary.get_functions()
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": _SEED})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]

    mutated = target.read_bytes()
    mutation_address = records[0]["start_address"] if len(records) == 1 else -1
    mutation_offset = text_start + mutation_address - text_address
    patch_size = len(bytes.fromhex(records[0]["mutated_bytes"])) if len(records) == 1 else 0
    patch_offsets = set(range(mutation_offset, mutation_offset + patch_size))
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original, mutated, strict=False)) if before != after
    }
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = _architecture(reopened)
        patched_bytes = reopened.read_bytes(mutation_address, patch_size)

    original_code = original[text_start : text_start + text["size"]]
    mutated_code = mutated[text_start : text_start + text["size"]]
    checks = {
        "pinned Mach-O i386 fixture": hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256,
        "Mach-O i386 object": architecture == reopened_architecture == _ARCHITECTURE,
        "one deterministic count-zero patch": result["total_patched"] == 1
        and result["functions_patched"] == 1
        and len(functions) == 1
        and len(records) == 1
        and records[0]["metadata"]["original_mnemonic"] == "jecxz",
        "replacement uses local count guard and near jump": patched_bytes[:2] == bytes.fromhex("e302")
        and patched_bytes[2:4] == bytes.fromhex("eb05")
        and patched_bytes[4:5] == b"\xe9"
        and patch_size == _PATCH_SIZE,
        "only the count branch and its NOP slack changed": bool(changed_offsets)
        and changed_offsets <= patch_offsets
        and original[mutation_offset : mutation_offset + 2] == bytes.fromhex("e30d"),
        "Mach-O header and file size preserved": len(original) == len(mutated) and original[:28] == mutated[:28],
        "emulated full state preserved across all observed EFLAGS combinations": all(
            _execute_function(original_code, ecx, flags) == _execute_function(mutated_code, ecx, flags)
            for ecx in (0, 1, 0xFFFFFFFF)
            for flags in _FLAG_COMBINATIONS
        ),
    }
    expect(
        all(checks.values()),
        {
            "checks": checks,
            "result": result,
            "records": records,
            "patched_bytes": patched_bytes.hex(),
            "changed_offsets": sorted(changed_offsets),
            "patch_offsets": sorted(patch_offsets),
        },
    )


@pytest.mark.integration
def test_macho_x86_short_jump_probability_zero_is_full_image_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = ShortJumpPatchingPass({"probability": 0.0, "seed": _SEED})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_patched"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained Mach-O i386 patch records")
    expect(not writes, f"probability=0 attempted Mach-O i386 writes: {writes!r}")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete Mach-O i386 image")


@pytest.mark.integration
def test_macho_x86_short_jump_rejects_non_nop_slack_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        text_start = int(text["paddr"])

    unsafe_image = bytearray(target.read_bytes())
    unsafe_image[text_start + 4] = 0xCC
    target.write_bytes(unsafe_image)
    original_image = target.read_bytes()
    writes: list[tuple[int, bytes]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        write_bytes = binary.write_bytes

        def capture_write(address: int, data: bytes) -> bool:
            writes.append((address, data))
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", capture_write)
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": _SEED})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_patched"] == 0, result)
    expect(not mutation_pass.get_records(), "unsafe NOP slack retained Mach-O i386 patch records")
    expect(not writes, f"unsafe NOP slack attempted Mach-O i386 writes: {writes!r}")
    expect(target.read_bytes() == original_image, "unsafe NOP slack changed the complete Mach-O i386 image")


@pytest.mark.integration
def test_macho_x86_short_jump_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    partial_writes: list[tuple[int, int]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        write_bytes = binary.write_bytes

        def fail_after_partial_write(address: int, data: bytes) -> bool:
            current = binary.read_bytes(address, len(data))
            if not partial_writes and current != data and len(data) >= _PARTIAL_WRITE_SIZE:
                partial_writes.append((address, _PARTIAL_WRITE_SIZE))
                write_bytes(address, data[:_PARTIAL_WRITE_SIZE])
                return False
            return write_bytes(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_after_partial_write)
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": _SEED})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(partial_writes, "Mach-O i386 fixture did not attempt a partial short-jump write")
    expect(result["total_patched"] == 0, result)
    expect(not mutation_pass.get_records(), "partial short-jump write retained Mach-O i386 mutation records")
    expect(target.read_bytes() == original_image, "partial short-jump write changed the full Mach-O i386 image")


@pytest.mark.integration
def test_macho_x86_short_jump_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validations: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": _SEED})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "Mach-O i386 short-jump mutation did not reach validator rejection")
    expect(result["total_patched"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained Mach-O i386 patch records")
    expect(target.read_bytes() == original_image, "validator rejection changed the full Mach-O i386 image")


@pytest.mark.integration
def test_macho_x86_short_jump_validation_exception_restores_full_image(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validation_error = RuntimeError("synthetic Mach-O i386 short-jump validator failure")

    def fail_validation(*_args: Any) -> Any:
        raise validation_error

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section["name"].endswith("__text"))
        binary.r2.cmd(f"af @ {text['vaddr']}")
        binary._functions_cache = None
        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": _SEED})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {}, validate_mutation=fail_validation
            )
        )
        with pytest.raises(RuntimeError, match="synthetic Mach-O i386 short-jump validator failure") as raised:
            mutation_pass.apply(binary)
        binary.save()

    expect(raised.value is validation_error, "validator exception identity was not preserved")
    expect(not mutation_pass.get_records(), "validator exception rollback retained Mach-O i386 patch records")
    expect(target.read_bytes() == original_image, "validator exception changed the full Mach-O i386 image")
