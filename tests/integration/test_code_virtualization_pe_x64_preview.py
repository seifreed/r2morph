"""Bounded PE32+ fixed-base CodeVirtualization proof using a pinned fixture."""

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
from r2morph.mutations.code_virtualization_inject import (
    _pe_preview_cave,
    is_pe_fixed_base_preview_target,
    predict_blob_vaddr,
)
from r2morph.session import MorphSession
from r2morph.validation.manager_models import ValidationOutcome
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).parents[1] / "fixtures" / "code_virtualization_pe_x64.exe"
_FIXTURE_SHA256 = "8b8daa5461e2ec3597e365765c6bdf8e3ab6c60f6a2fcb8fee8c0531e9523844"
_IMAGE_BASE = 0x140000000
_STACK_BASE = 0x700000000000
_STACK_SIZE = 0x10000
_RETURN_SENTINEL = 0x710000000000
_EXPECTED_EAX = 42


def _pe_layout(image: bytes) -> tuple[int, int, list[tuple[int, int, int, int]]]:
    pe_offset = struct.unpack_from("<I", image, 0x3C)[0]
    section_count = struct.unpack_from("<H", image, pe_offset + 6)[0]
    optional_size = struct.unpack_from("<H", image, pe_offset + 20)[0]
    optional = pe_offset + 24
    image_base = struct.unpack_from("<Q", image, optional + 24)[0]
    entry_rva = struct.unpack_from("<I", image, optional + 16)[0]
    image_size = struct.unpack_from("<I", image, optional + 56)[0]
    sections_offset = optional + optional_size
    sections: list[tuple[int, int, int, int]] = []
    for index in range(section_count):
        base = sections_offset + index * 40
        virtual_size = struct.unpack_from("<I", image, base + 8)[0]
        rva = struct.unpack_from("<I", image, base + 12)[0]
        raw_size = struct.unpack_from("<I", image, base + 16)[0]
        raw_offset = struct.unpack_from("<I", image, base + 20)[0]
        sections.append((rva, raw_size, raw_offset, max(virtual_size, raw_size)))
    expect(image_base == _IMAGE_BASE)
    return entry_rva, image_size, sections


def _emulate_eax(path: Path) -> int:
    unicorn = pytest.importorskip("unicorn")
    x86_const = pytest.importorskip("unicorn.x86_const")
    image = path.read_bytes()
    entry_rva, image_size, sections = _pe_layout(image)
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    uc.mem_map(_IMAGE_BASE, (image_size + 0xFFF) & ~0xFFF)
    for rva, raw_size, raw_offset, _virtual_size in sections:
        if raw_size:
            uc.mem_write(_IMAGE_BASE + rva, image[raw_offset : raw_offset + raw_size])
    uc.mem_map(_STACK_BASE, _STACK_SIZE)
    uc.mem_map(_RETURN_SENTINEL, 0x1000)
    rsp = _STACK_BASE + _STACK_SIZE // 2
    uc.mem_write(rsp, struct.pack("<Q", _RETURN_SENTINEL))
    uc.reg_write(x86_const.UC_X86_REG_RSP, rsp)
    uc.emu_start(_IMAGE_BASE + entry_rva, _RETURN_SENTINEL, count=2_000_000)
    return int(uc.reg_read(x86_const.UC_X86_REG_EAX))


def _mutate(path: Path, probability: float = 1.0) -> dict[str, int]:
    binary = Binary(path, writable=True)
    binary.open()
    try:
        result = CodeVirtualizationPass(
            config={"probability": probability, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        ).run(binary)
        binary.save()
        return result
    finally:
        binary.close()


def test_fixed_base_pe_x64_straight_line_preview_preserves_semantics(tmp_path: Path) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256)
    original = tmp_path / "original.exe"
    mutated = tmp_path / "mutated.exe"
    shutil.copyfile(_FIXTURE, original)
    shutil.copyfile(_FIXTURE, mutated)

    expect(_emulate_eax(original) == _EXPECTED_EAX)
    stats = _mutate(mutated)
    expect(stats["functions_virtualized"] == 1)
    expect(stats["total_instructions"] > 0)
    expect(_emulate_eax(mutated) == _EXPECTED_EAX)


@pytest.mark.parametrize("rejection", ["dynamic_base", "relocation_directory", "exception_directory"])
def test_pe_preview_rejects_loader_relocation_targets_without_mutation(tmp_path: Path, rejection: str) -> None:
    candidate = tmp_path / f"{rejection}.exe"
    image = bytearray(_FIXTURE.read_bytes())
    pe_offset = struct.unpack_from("<I", image, 0x3C)[0]
    optional = pe_offset + 24
    if rejection == "dynamic_base":
        flags = struct.unpack_from("<H", image, optional + 70)[0]
        struct.pack_into("<H", image, optional + 70, flags | 0x40)
    elif rejection == "exception_directory":
        struct.pack_into("<II", image, optional + 112 + 3 * 8, 0x1000, 0x100)
    else:
        struct.pack_into("<II", image, optional + 112 + 5 * 8, 0x1000, 0x100)
    candidate.write_bytes(image)
    before = candidate.read_bytes()

    binary = Binary(candidate, writable=True)
    binary.open()
    try:
        binary.analyze("aaa")
        expect(not is_pe_fixed_base_preview_target(binary))
        result = CodeVirtualizationPass(config={"probability": 1.0}).run(binary)
        binary.save()
        expect(result["functions_virtualized"] == 0)
        expect(result["mutations_applied"] == 0)
    finally:
        binary.close()
    expect(candidate.read_bytes() == before)


def test_pe_preview_refuses_cave_with_incoming_xref() -> None:
    with Binary(_FIXTURE, writable=False) as binary:
        binary.analyze("aaa")
        candidate = _pe_preview_cave(binary)
        expect(candidate is not None)
        cave_address = candidate[0]
        text = next(section for section in binary.r2.cmdj("iSj") if section.get("name") == ".text")
        binary.r2.cmd(f"ax {cave_address} @ 0x{text['vaddr']:x}")
        references = binary.r2.cmdj("axlj")
        expect(
            any(
                isinstance(reference, dict) and reference.get("to", reference.get("addr")) == cave_address
                for reference in references
            )
        )

        remaining_candidate = _pe_preview_cave(binary)
        expect(
            remaining_candidate is None
            or not remaining_candidate[0] <= cave_address < remaining_candidate[0] + remaining_candidate[1]
        )
        expect(predict_blob_vaddr(binary) == (None if remaining_candidate is None else remaining_candidate[0]))


@pytest.mark.integration
def test_probability_zero_is_a_full_pe_image_noop(tmp_path: Path) -> None:
    candidate = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, candidate)
    original = candidate.read_bytes()

    result = _mutate(candidate, probability=0.0)

    expect(result["functions_virtualized"] == result["mutations_applied"] == 0, result)
    expect(candidate.read_bytes() == original, "probability=0 changed the complete PE x86-64 image")


@pytest.mark.integration
def test_partial_pe_cave_write_restores_full_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    candidate = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, candidate)
    original = candidate.read_bytes()

    with Binary(candidate, writable=True) as binary:
        binary.analyze("aaa")
        cave = _pe_preview_cave(binary)
        expect(cave is not None, "fixture did not expose its fixed-image code cave")
        cave_address = cave[0]
        real_read, real_write = binary.read_bytes, binary.write_bytes
        fault_injected = False

        def partial_cave_write(address: int, data: bytes) -> bool:
            nonlocal fault_injected
            if address == cave_address and data != real_read(address, len(data)) and not fault_injected:
                fault_injected = True
                expect(real_write(address, data[:1]), "could not inject partial PE code-cave write")
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_cave_write)
        result = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        ).run(binary)
        binary.save()

    expect(fault_injected, "PE virtualization did not attempt the injected cave write")
    expect(result["functions_virtualized"] == result["mutations_applied"] == 0, result)
    expect(candidate.read_bytes() == original, "partial PE cave write changed the full image")


@pytest.mark.integration
@pytest.mark.parametrize("validation", ["reject", "raise"])
def test_pe_validation_failure_restores_full_image(tmp_path: Path, validation: str) -> None:
    session = MorphSession(tmp_path / "session")
    working = session.start(_FIXTURE)
    original = working.read_bytes()

    def validate(_binary: Any, _record: dict[str, Any]) -> ValidationOutcome:
        if validation == "raise":
            raise OSError("injected PE validation failure")
        return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    with Binary(working, writable=True) as binary:
        mutation_pass = CodeVirtualizationPass(
            config={"probability": 1.0, "max_functions": 1, "vm_nesting_depth": 1, "seed": 42}
        )
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(validate_mutation=validate),
            session=session,
            checkpoint_per_mutation=True,
        )
        if validation == "raise":
            with pytest.raises(OSError, match="injected PE validation failure"):
                mutation_pass.run(binary)
        else:
            result = mutation_pass.run(binary)
            expect(result["functions_virtualized"] == result["mutations_applied"] == 0, result)
        binary.save()
        expect(not mutation_pass.get_records(), "failed validation retained a mutation record")

    expect(working.read_bytes() == original, "validation failure changed the complete PE x86-64 image")
