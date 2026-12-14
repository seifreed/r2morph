# ruff: noqa: S101
"""Bounded ELF64 AArch64 CodeVirtualization public-path evidence."""

from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import unicorn
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X19,
)

from r2morph.core.binary import Binary
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from r2morph.platform.elf_handler import ELFHandler
from r2morph.session import MorphSession
from r2morph.validation.manager_models import ValidationOutcome

_ROOT = Path(__file__).resolve().parents[2]
_SOURCE = _ROOT / "tests" / "fixtures" / "code_virtualization_elf_aarch64.s"
_EXIT = 0x300000
_STACK = 0x400000
_PAGE = 0x1000
_NOP = bytes.fromhex("1f2003d5")
_CALLER_X19 = 0x1919
_SHT_SYMTAB = 2
_PT_GNU_STACK = 0x6474E551
_PT_LOAD = 1


def _build_fixture(path: Path, *, source: str | None = None, relocatable: bool = False) -> Path:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is required to build the ELF64 AArch64 fixture")
    asm = path.with_suffix(".s")
    asm.write_text(source if source is not None else _SOURCE.read_text())
    command = [clang, "-target", "aarch64-linux-gnu", "-nostdlib", "-static", "-fuse-ld=lld"]
    if relocatable:
        command.extend(["-c", "-o", str(path), str(asm)])
    else:
        command.extend(
            [
                "-Wl,-e,_start",
                "-Wl,--image-base=0",
                "-Wl,-Ttext=0x10000",
                "-Wl,-z,max-page-size=4096",
                "-Wl,--build-id=none",
                "-o",
                str(path),
                str(asm),
            ]
        )
    result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)  # noqa: S603
    assert result.returncode == 0, (result.stdout, result.stderr)
    return path


def _run(text: bytes, text_address: int, entry: int) -> tuple[int, int, int, int]:
    emu: Any = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    start = text_address & ~(_PAGE - 1)
    end = (text_address + len(text) + _PAGE - 1) & ~(_PAGE - 1)
    emu.mem_map(start, end - start)
    emu.mem_write(text_address, text)
    emu.mem_map(_STACK, _PAGE)
    emu.reg_write(UC_ARM64_REG_X0, 0xA5A51357)
    emu.reg_write(UC_ARM64_REG_X19, 0x1919)
    emu.reg_write(UC_ARM64_REG_SP, _STACK + 0x800)
    emu.reg_write(UC_ARM64_REG_LR, _EXIT)
    emu.reg_write(UC_ARM64_REG_NZCV, 0x60000000)
    emu.emu_start(entry, _EXIT, count=2000)
    return (
        emu.reg_read(UC_ARM64_REG_X0),
        emu.reg_read(UC_ARM64_REG_X19),
        emu.reg_read(UC_ARM64_REG_SP),
        emu.reg_read(UC_ARM64_REG_NZCV),
    )


def _analyze(binary: Binary) -> int:
    binary.analyze("aaa")
    functions = binary.r2.cmdj("aflj") or []
    target = next(item for item in functions if item.get("name") == "sym.cv_elf_aarch64_leaf")
    return int(target["addr"])


@pytest.mark.integration
def test_public_elf64_aarch64_virtualization_preserves_unicorn_state(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "code_virtualization_elf_aarch64")
    with Binary(target, writable=True) as binary:
        entry = _analyze(binary)
        image = CodeVirtualizationPass._elf_aarch64_text_image(binary)
        assert image is not None
        candidate = CodeVirtualizationPass._elf_aarch64_candidate(image, binary, entry, set())
        assert candidate is not None
        assert candidate.continuation == entry + 16
        before = _run(image.text_bytes, image.text_address, entry)
        mutation_pass = CodeVirtualizationPass({"probability": 1.0, "max_functions": 1, "seed": 31})
        result = mutation_pass.run(binary)
        assert result["functions_virtualized"] == 1, result
        record = mutation_pass.get_records()[0].to_dict()
        assert record["metadata"]["loader_contract"] == "static_elf64_et_exec_no_dynamic_no_relocations_no_unwind"
        mutated = binary.read_bytes(image.text_address, image.text_size)
        assert _run(mutated, image.text_address, entry) == before
        assert binary.read_bytes(candidate.continuation, 4) == bytes.fromhex("c0035fd6")
        assert before[1] == _CALLER_X19  # RET X30 returned before the fall-through canary.
        binary.save()


@pytest.mark.integration
def test_elf64_aarch64_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "code_virtualization_elf_aarch64")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        mutation_pass = CodeVirtualizationPass({"probability": 0.0, "max_functions": 1, "seed": 31})
        result = mutation_pass.run(binary)
        assert result["functions_virtualized"] == 0, result
        binary.save()
    assert not mutation_pass.get_records()
    assert target.read_bytes() == original


@pytest.mark.integration
def test_elf64_aarch64_partial_entry_write_rolls_back_both_sites(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _build_fixture(tmp_path / "code_virtualization_elf_aarch64")
    original = target.read_bytes()
    with Binary(target, writable=True) as binary:
        entry = _analyze(binary)
        write = binary.write_bytes
        failed = False

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal failed
            previous = binary.read_bytes(address, len(data))
            if address == entry and data != previous and not failed:
                failed = True
                assert write(address, data[:4])
                return False
            return write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = CodeVirtualizationPass({"probability": 1.0, "seed": 31}).run(binary)
        assert result["functions_virtualized"] == 0, result
        binary.save()
    assert failed and target.read_bytes() == original


@pytest.mark.integration
def test_elf64_aarch64_rejects_failed_validation_and_restores_image(tmp_path: Path) -> None:
    source = _build_fixture(tmp_path / "source")
    session = MorphSession(tmp_path / "session")
    working = session.start(source)

    class RejectValidation:
        def validate_mutation(self, _binary: Any, _record: dict[str, Any]) -> ValidationOutcome:
            return ValidationOutcome(validator_type="test", passed=False, scope="mutation")

    original = source.read_bytes()
    with Binary(working, writable=True) as binary:
        mutation_pass = CodeVirtualizationPass({"probability": 1.0, "seed": 31})
        mutation_pass.bind_runtime(validation_manager=RejectValidation(), session=session, checkpoint_per_mutation=True)
        assert mutation_pass.run(binary)["functions_virtualized"] == 0
        binary.save()
    assert working.read_bytes() == original


@pytest.mark.integration
def test_elf64_aarch64_validator_exception_restores_image(tmp_path: Path) -> None:
    source = _build_fixture(tmp_path / "source")
    session = MorphSession(tmp_path / "session")
    working = session.start(source)

    def fail_validation(_binary: Any, _record: dict[str, Any]) -> None:
        raise OSError("injected validation failure")

    original = source.read_bytes()
    with Binary(working, writable=True) as binary:
        mutation_pass = CodeVirtualizationPass({"probability": 1.0, "seed": 31})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(validate_mutation=fail_validation),
            session=session,
            checkpoint_per_mutation=True,
        )
        with pytest.raises(OSError, match="injected validation failure"):
            mutation_pass.run(binary)
        binary.save()
    assert not mutation_pass.get_records()
    assert working.read_bytes() == original


@pytest.mark.integration
@pytest.mark.parametrize(
    "unsafe",
    [
        "et_dyn",
        "relocation",
        "unwind",
        "incoming_cave_reference",
        "symbol_ownership",
        "missing_symbols",
        "entrypoint_cave",
        "second_page_alias",
        "missing_cave",
        "relocatable",
    ],
)
def test_elf64_aarch64_rejects_unsupported_loader_contract_without_mutation(  # noqa: PLR0915
    unsafe: str, tmp_path: Path
) -> None:
    source_text = _SOURCE.read_text()
    if unsafe in {"incoming_cave_reference", "symbol_ownership"}:
        source_text = source_text.replace(
            "cv_elf_aarch64_cave:\n    ret\n",
            "cv_elf_aarch64_cave:\n    ret\n.globl cv_elf_aarch64_cave_body\ncv_elf_aarch64_cave_body:\n",
        )
    if unsafe == "incoming_cave_reference":
        source_text = source_text.replace("_start:\n    b .", "_start:\n    adr x0, cv_elf_aarch64_cave_body\n    b .")
    if unsafe == "unwind":
        source_text = source_text.replace(
            '.section .note.GNU-stack,"",%progbits',
            ".globl cv_unwind_marker\n.type cv_unwind_marker,%function\n"
            "cv_unwind_marker:\n.cfi_startproc\n ret\n.cfi_endproc\n"
            '.section .note.GNU-stack,"",%progbits',
        )
    target = _build_fixture(
        tmp_path / "code_virtualization_elf_aarch64", source=source_text, relocatable=unsafe == "relocatable"
    )
    original = bytearray(target.read_bytes())
    if unsafe == "et_dyn":
        struct.pack_into("<H", original, 16, 3)
        target.write_bytes(original)
    elif unsafe == "entrypoint_cave":
        text = next(item for item in ELFHandler(target).get_sections() if item.get("name") == ".text")
        start, size = int(text["offset"]), int(text["size"])
        text_bytes = bytes(original[start : start + size])
        anchor = text_bytes.index(bytes.fromhex("c0035fd6") + _NOP)
        struct.pack_into("<Q", original, 24, int(text["vaddr"]) + anchor + 4)
        target.write_bytes(original)
    elif unsafe == "second_page_alias":
        handler = ELFHandler(target)
        text = next(item for item in handler.get_sections() if item.get("name") == ".text")
        text_address, text_size = int(text["vaddr"]), int(text["size"])
        assert text_size > _PAGE and (text_address + text_size) % _PAGE != 0
        alias_address = ((text_address + text_size + _PAGE - 1) & ~(_PAGE - 1)) - 4
        segment = next(item for item in handler.get_segments() if item.get("type") == _PT_GNU_STACK)
        program_table = struct.unpack_from("<Q", original, 32)[0]
        program_entry_size = struct.unpack_from("<H", original, 54)[0]
        header = program_table + int(segment["index"]) * program_entry_size
        file_page_end = (int(text["offset"]) + text_size + _PAGE - 1) & ~(_PAGE - 1)
        alias_offset = file_page_end + (alias_address & (_PAGE - 1))
        if alias_offset > len(original):
            original.extend(bytes(alias_offset - len(original)))
        struct.pack_into(
            "<IIQQQQQQ", original, header, _PT_LOAD, 4, alias_offset, alias_address, alias_address, 0, 1, _PAGE
        )
        target.write_bytes(original)
    elif unsafe == "relocation":
        handler = ELFHandler(target)
        section = next(item for item in handler.get_sections() if item.get("name") not in {"", ".text"})
        section_table = struct.unpack_from("<Q", original, 40)[0]
        section_entry_size = struct.unpack_from("<H", original, 58)[0]
        struct.pack_into("<I", original, section_table + int(section["index"]) * section_entry_size + 4, 4)  # SHT_RELA
        target.write_bytes(original)
    elif unsafe == "missing_symbols":
        handler = ELFHandler(target)
        section = next(item for item in handler.get_sections() if item.get("type") == _SHT_SYMTAB)
        section_table = struct.unpack_from("<Q", original, 40)[0]
        section_entry_size = struct.unpack_from("<H", original, 58)[0]
        struct.pack_into("<I", original, section_table + int(section["index"]) * section_entry_size + 4, 0)
        target.write_bytes(original)
    elif unsafe == "missing_cave":
        text = next(item for item in ELFHandler(target).get_sections() if item.get("name") == ".text")
        start = int(text["offset"])
        text_bytes = bytes(original[start : start + int(text["size"])])
        anchor = text_bytes.index(bytes.fromhex("c0035fd6") + _NOP)
        cave_start = start + anchor + 4
        cave_size = text_bytes[anchor + 4 :].count(_NOP)
        original[cave_start : cave_start + cave_size * 4] = bytes(cave_size * 4)
        target.write_bytes(original)
    with Binary(target, writable=True) as binary:
        if unsafe == "second_page_alias":
            assert CodeVirtualizationPass._elf_aarch64_text_image(binary) is None
        result = CodeVirtualizationPass({"probability": 1.0, "seed": 31}).run(binary)
        binary.save()
    assert result["functions_virtualized"] == 0, result
    assert target.read_bytes() == bytes(original)


@pytest.mark.integration
def test_elf64_aarch64_support_cell_is_dispatched() -> None:
    assert CodeVirtualizationPass().get_support().supports("ELF", "arm64")


@pytest.mark.integration
def test_elf64_aarch64_candidate_must_fit_validated_text(tmp_path: Path) -> None:
    target = _build_fixture(tmp_path / "code_virtualization_elf_aarch64")
    with Binary(target) as binary:
        entry = _analyze(binary)
        image = CodeVirtualizationPass._elf_aarch64_text_image(binary)
        assert image is not None
        assert CodeVirtualizationPass._elf_aarch64_candidate(image, binary, image.text_address - 4, set()) is None
        assert (
            CodeVirtualizationPass._elf_aarch64_candidate(image, binary, image.text_address + image.text_size, set())
            is None
        )
        assert CodeVirtualizationPass._elf_aarch64_candidate(image, binary, entry, set()) is not None
