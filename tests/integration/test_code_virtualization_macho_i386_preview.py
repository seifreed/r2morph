"""Bounded i386 Mach-O CodeVirtualization proof for a pinned MH_EXECUTE fixture."""

from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from r2morph.session import MorphSession
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).parents[1] / "fixtures" / "code_virtualization_macho_i386"
_FIXTURE_SHA256 = "7498bc247ad1dc1bd9a2e5e879084fafd33346251ef07d86b5c7f65c49e86b9c"
_FUNCTION_RVA = 0x1006
_STACK_BASE = 0x70000000
_STACK_SIZE = 0x4000
_RETURN_SENTINEL = 0x71000000
_EXPECTED_EAX = 42
_TRAMPOLINE_WRITE_NUMBER = 2
_EXPECTED_TRANSACTION_WRITES = 4


def _function_address(binary: Binary) -> int:
    binary.analyze("aaa")
    binary.r2.cmd(f"af @ 0x{_FUNCTION_RVA:x}")
    binary._functions_cache = None
    functions = binary.get_functions()
    expect(any(int(function.get("addr", -1)) == _FUNCTION_RVA for function in functions), functions)
    return _FUNCTION_RVA


def _emulate_target(path: Path) -> tuple[int, int, int, int, int]:
    unicorn = pytest.importorskip("unicorn")
    x86_const = pytest.importorskip("unicorn.x86_const")
    image = path.read_bytes()
    _, _, _, _, command_count, _, _ = struct.unpack_from("<IiiIIII", image)
    cursor = 28
    segments: list[tuple[int, int, int, int]] = []
    for _ in range(command_count):
        command, command_size = struct.unpack_from("<II", image, cursor)
        if command == 1:
            _name, vmaddr, vmsize, fileoff, filesize, _, _, _ = struct.unpack_from("<16sIIIIiiI", image, cursor + 8)
            segments.append((vmaddr, vmsize, fileoff, filesize))
        cursor += command_size
    text_segment = next(segment for segment in segments if segment[2] == 0)
    vmaddr, vmsize, fileoff, filesize = text_segment
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    mapping_start = vmaddr & ~0xFFF
    mapping_size = (vmaddr + vmsize - mapping_start + 0xFFF) & ~0xFFF
    uc.mem_map(mapping_start, mapping_size)
    uc.mem_write(vmaddr, image[fileoff : fileoff + filesize])
    uc.mem_map(_STACK_BASE, _STACK_SIZE)
    uc.mem_map(_RETURN_SENTINEL, 0x1000)
    stack_pointer = _STACK_BASE + _STACK_SIZE // 2
    uc.mem_write(stack_pointer, struct.pack("<I", _RETURN_SENTINEL))
    uc.reg_write(x86_const.UC_X86_REG_ESP, stack_pointer)
    for register, value in (
        ("EBX", 0x11223344),
        ("EBP", 0x55667788),
        ("ESI", 0x12345678),
        ("EDI", 0x87654321),
    ):
        uc.reg_write(getattr(x86_const, f"UC_X86_REG_{register}"), value)
    runtime_function = vmaddr + _FUNCTION_RVA
    uc.emu_start(runtime_function, _RETURN_SENTINEL, count=1_000_000)
    return (
        int(uc.reg_read(x86_const.UC_X86_REG_EAX)),
        int(uc.reg_read(x86_const.UC_X86_REG_ESP)),
        int(uc.reg_read(x86_const.UC_X86_REG_EBX)),
        int(uc.reg_read(x86_const.UC_X86_REG_ESI)),
        int(uc.reg_read(x86_const.UC_X86_REG_EDI)),
    )


def _run(path: Path, probability: float = 1.0) -> dict[str, Any]:
    with Binary(path, writable=True) as binary:
        _function_address(binary)
        result = CodeVirtualizationPass(
            config={"probability": probability, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        ).run(binary)
        binary.save()
        return result


@pytest.mark.integration
def test_macho_i386_code_virtualization_preserves_abi_state(tmp_path: Path) -> None:
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)
    original = tmp_path / "original"
    mutated = tmp_path / "mutated"
    shutil.copyfile(_FIXTURE, original)
    shutil.copyfile(_FIXTURE, mutated)

    before = _emulate_target(original)
    result = _run(mutated)
    after = _emulate_target(mutated)

    expect(before[0] == after[0] == _EXPECTED_EAX, {"before": before, "after": after})
    expect(before[1:] == after[1:], {"before": before, "after": after})
    expect(result["functions_virtualized"] == result["mutations_applied"] == 1, result)


@pytest.mark.integration
def test_macho_i386_probability_zero_is_a_full_image_noop(tmp_path: Path) -> None:
    candidate = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, candidate)
    original = candidate.read_bytes()

    result = _run(candidate, probability=0.0)

    expect(result["functions_virtualized"] == result["mutations_applied"] == 0, result)
    expect(candidate.read_bytes() == original, "probability=0 changed the complete Mach-O i386 image")


@pytest.mark.integration
def test_macho_i386_rejects_pie_without_modification(tmp_path: Path) -> None:
    candidate = tmp_path / "pie"
    image = bytearray(_FIXTURE.read_bytes())
    flags = struct.unpack_from("<I", image, 24)[0]
    struct.pack_into("<I", image, 24, flags | 0x00200000)
    candidate.write_bytes(image)
    original = candidate.read_bytes()

    result = _run(candidate)

    expect(result["functions_virtualized"] == result["mutations_applied"] == 0, result)
    expect(candidate.read_bytes() == original, "PIE Mach-O i386 was modified")


@pytest.mark.integration
@pytest.mark.parametrize(
    ("header_offset", "header_value"),
    [(4, 0x01000007), (8, 0x7FFFFFFF)],
    ids=("wrong-cpu-type", "unsupported-cpu-subtype"),
)
def test_macho_i386_rejects_mismatched_cpu_header_without_writes(
    tmp_path: Path,
    header_offset: int,
    header_value: int,
) -> None:
    candidate = tmp_path / _FIXTURE.name
    image = bytearray(_FIXTURE.read_bytes())
    struct.pack_into("<i", image, header_offset, header_value)
    candidate.write_bytes(image)
    original = candidate.read_bytes()

    with Binary(candidate, writable=True) as binary:
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        ).run(binary)
        binary.save()

    expect(result["functions_virtualized"] == result["mutations_applied"] == 0, result)
    expect(candidate.read_bytes() == original, "mismatched Mach-O CPU header was modified")


@pytest.mark.integration
def test_macho_i386_partial_write_restores_full_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    candidate = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, candidate)
    original = candidate.read_bytes()

    with Binary(candidate, writable=True) as binary:
        _function_address(binary)
        real_write = binary.write_bytes
        calls = 0

        def partial_second_write(address: int, data: bytes) -> bool:
            nonlocal calls
            calls += 1
            if calls == _TRAMPOLINE_WRITE_NUMBER:
                expect(real_write(address, data[:1]), "could not inject partial Mach-O trampoline write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_second_write)
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        ).run(binary)
        binary.save()

    expect(calls >= _EXPECTED_TRANSACTION_WRITES, f"fixture did not reach both transaction write sites: {calls}")
    expect(result["functions_virtualized"] == result["mutations_applied"] == 0, result)
    expect(candidate.read_bytes() == original, "partial write changed the full Mach-O i386 image")


@pytest.mark.integration
@pytest.mark.parametrize("validation", ["reject", "raise"])
def test_macho_i386_validation_failure_restores_full_image(tmp_path: Path, validation: str) -> None:
    session = MorphSession(tmp_path / "session")
    working = session.start(_FIXTURE)
    original = working.read_bytes()

    def validate(_binary: Any, _record: dict[str, Any]) -> ValidationOutcome:
        if validation == "raise":
            raise OSError("injected i386 validation failure")
        return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    with Binary(working, writable=True) as binary:
        _function_address(binary)
        mutation_pass = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(validate_mutation=validate),
            session=session,
            checkpoint_per_mutation=True,
        )
        if validation == "raise":
            with pytest.raises(OSError, match="injected i386 validation failure"):
                mutation_pass.run(binary)
        else:
            result = mutation_pass.run(binary)
            expect(result["functions_virtualized"] == result["mutations_applied"] == 0, result)
        binary.save()
        expect(not mutation_pass.get_records(), "failed validation retained a mutation record")

    expect(working.read_bytes() == original, "validation failure changed the complete Mach-O i386 image")
