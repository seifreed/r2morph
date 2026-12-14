"""Bounded PE32+ ARM64 stack-string evidence using Unicorn emulation."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import UC_ARM64_REG_NZCV, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30

from r2morph.core.binary import Binary
from r2morph.mutations.stack_strings import (
    EncodingScheme,
    StackStringsPass,
    _arm64_string_setup_indices,
    _find_arm64_string_reference,
    _find_function_instructions,
    _instruction_address,
    _instruction_text,
)
from tests.utils.assertions import expect
from tests.utils.pe_arm64_addresses import pe_arm64_address, pe_arm64_va

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_stack_strings.exe"
_FIXTURE_SHA256 = "1ede01533457b18f6eed79487f84fedfbe4f8ffd8dc8ded3dfff7174d4581f17"
_SECOND_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_stack_strings_second.exe"
_SECOND_FIXTURE_SHA256 = "e1198930021c2fe609b08a44bc5a0349a19125dbce0891a66ab440774b3dbc39"
_IMAGE_BASE_RVA = 0x1000
_IMAGE_SIZE = 0x4000
_IMAGE_BASE = 0x140000000
_ARM64_BITS = 64
_STACK_BASE = 0x70000000
_RETURN_SENTINEL = 0x8000
_STRING = b"stack-string-pe-arm64"
_SECOND_STRING = b"arm64-second-stack-literal"
_TRANSACTIONAL_SITE_WRITES_BEFORE_FAILURE = 2
_MINIMUM_PARTIAL_WRITE_BYTES = 2


def _run_image(image: bytes, sections: list[dict[str, int | str]]) -> tuple[int, int, int, int]:
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_IMAGE_BASE, _IMAGE_SIZE, UC_PROT_ALL)
    for section in sections:
        if section.get("name") not in {".text", ".rdata", ".cave"}:
            continue
        file_offset, address, size = (
            int(section["paddr"]),
            pe_arm64_va(int(section["vaddr"])),
            int(section["size"]),
        )
        emulator.mem_write(address, image[file_offset : file_offset + size])
    emulator.mem_map(_STACK_BASE, 0x10000, UC_PROT_ALL)
    emulator.reg_write(UC_ARM64_REG_SP, _STACK_BASE + 0x8000)
    emulator.reg_write(UC_ARM64_REG_X30, _RETURN_SENTINEL)
    emulator.reg_write(UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(_IMAGE_BASE + _IMAGE_BASE_RVA, _RETURN_SENTINEL, count=10000)
    return (
        emulator.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF,
        emulator.reg_read(UC_ARM64_REG_SP),
        emulator.reg_read(UC_ARM64_REG_X30),
        emulator.reg_read(UC_ARM64_REG_NZCV),
    )


def _reference_diagnostics(binary: Binary, string_info: dict[str, Any]) -> dict[str, Any]:
    address = int(string_info["address"])
    size = int(string_info["size"])
    readback: str
    xrefs: Any
    try:
        readback = binary.read_bytes(address, size + 1).hex()
    except Exception as error:
        readback = f"{type(error).__name__}: {error}"
    try:
        xrefs = binary.get_xrefs_to(address)
    except Exception as error:
        xrefs = f"{type(error).__name__}: {error}"
    functions = binary.r2.cmdj("aflj") or []
    function_addresses = {
        int(function["addr"])
        for function in [*functions, *binary.get_functions()]
        if isinstance(function.get("addr"), int)
    }
    function_addresses.update(
        int(xref["fcn_addr"])
        for xref in (xrefs if isinstance(xrefs, list) else [])
        if isinstance(xref, dict) and isinstance(xref.get("fcn_addr"), int)
    )
    setup_calls: list[dict[str, Any]] = []
    for function_address in sorted(function_addresses):
        try:
            instructions = _find_function_instructions(binary, function_address)
        except Exception as error:
            setup_calls.append({"function": hex(function_address), "error": f"{type(error).__name__}: {error}"})
            continue
        for index in range(len(instructions)):
            setup = _arm64_string_setup_indices(instructions, index)
            if setup is None or setup[1] + 1 >= len(instructions):
                continue
            site_index, setup_index = setup
            instruction_addresses = [
                _instruction_address(instructions[item]) for item in (site_index, setup_index, setup_index + 1)
            ]
            setup_calls.append(
                {
                    "function": hex(function_address),
                    "reference": _instruction_text(instructions[index]),
                    "setup": _instruction_text(instructions[setup_index]),
                    "call": _instruction_text(instructions[setup_index + 1]),
                    "addresses": [hex(address) if address is not None else None for address in instruction_addresses],
                }
            )
    try:
        reference = repr(_find_arm64_string_reference(binary, address))
    except Exception as error:
        reference = f"{type(error).__name__}: {error}"
    return {
        "string": hex(address),
        "readback": readback,
        "xrefs": xrefs,
        "reference_parser": reference,
        "setup_call_instructions": setup_calls,
    }


@pytest.mark.integration
def test_pe_arm64_stack_strings_mutates_secret_and_preserves_emulated_result(tmp_path: Path) -> None:
    original = _FIXTURE
    protected = tmp_path / "stack_strings_pe_arm64_mutated.exe"
    shutil.copy2(original, protected)
    before_bytes = original.read_bytes()
    expect(hashlib.sha256(before_bytes).hexdigest() == _FIXTURE_SHA256, "PE ARM64 StackStrings fixture changed")

    with Binary(protected, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
        rdata = next(section for section in sections if section.get("name") == ".rdata")
        cave = next(section for section in sections if section.get("name") == ".cave")
        text_start = int(text["vaddr"])
        for address in (0x1000, 0x1018):
            binary.r2.cmd(f"af @ {pe_arm64_address(address, text_start)}")
        before = _run_image(before_bytes, sections)
        mutation_pass = StackStringsPass(
            {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        string_info = next(
            string
            for section in binary.r2.cmdj("iSj") or []
            if str(section.get("name", "")).startswith((".rdata", ".rodata", ".data.rel.ro"))
            for string in mutation_pass._find_strings_in_section(binary, section)
            if string["data"] == _STRING
        )
        diagnostics = _reference_diagnostics(binary, string_info)
        result = mutation_pass.apply(binary)
        binary.save()

    after_bytes = protected.read_bytes()
    with Binary(protected) as binary:
        binary.analyze("aa")
        reopened = binary.get_arch_info()
    after = _run_image(after_bytes, sections)

    changed = {index for index, (old, new) in enumerate(zip(before_bytes, after_bytes, strict=False)) if old != new}
    text_start, text_end = int(text["paddr"]), int(text["paddr"]) + int(text["size"])
    data_start, data_end = int(rdata["paddr"]), int(rdata["paddr"]) + int(rdata["size"])
    cave_start, cave_end = int(cave["paddr"]), int(cave["paddr"]) + int(cave["size"])
    expect(
        architecture.get("format") == "PE32+"
        and architecture.get("machine") == "ARM64"
        and architecture.get("bits") == _ARM64_BITS,
        f"architecture={architecture}",
    )
    expect(result["strings_transformed"] == 1 and bool(changed), f"result={result}; diagnostics={diagnostics}")
    expect(
        all(
            text_start <= offset < text_end or data_start <= offset < data_end or cave_start <= offset < cave_end
            for offset in changed
        )
    )
    expect(_STRING not in after_bytes and b"\x00" + _STRING + b"\x00" not in after_bytes)
    expect(after == before and after[0] == sum(_STRING), f"before={before}, after={after}")
    expect(reopened.get("format") == "PE32+" and reopened.get("machine") == "ARM64")


def _copy_pinned_fixture(
    tmp_path: Path,
    source_path: Path = _FIXTURE,
    expected_sha256: str = _FIXTURE_SHA256,
) -> tuple[Path, bytes]:
    source = source_path.read_bytes()
    expect(
        hashlib.sha256(source).hexdigest() == expected_sha256,
        f"PE ARM64 StackStrings fixture changed: {source_path}",
    )
    target = tmp_path / source_path.name
    shutil.copyfile(source_path, target)
    return target, source


@pytest.mark.integration
def test_pe_arm64_stack_strings_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target, before = _copy_pinned_fixture(tmp_path)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = StackStringsPass(
            {"probability": 0.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "probability-zero run retained PE ARM64 stack-string records")
    expect(target.read_bytes() == before, "probability-zero run changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_stack_strings_rejects_unsupported_reference_without_writes(tmp_path: Path) -> None:
    target, _source = _copy_pinned_fixture(tmp_path)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        # Replace the ADD that completes ADRP+ADD+BL with NOP. The remaining
        # address xref is not a supported string-setup/call sequence.
        address = pe_arm64_address(0x1008, int(text["vaddr"]))
        expect(binary.write_bytes(address, bytes.fromhex("1f2003d5")), "could not make reference unsupported")
        binary.save()

    unsupported_image = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = StackStringsPass(
            {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "unsupported PE ARM64 reference retained a mutation record")
    expect(target.read_bytes() == unsupported_image, "unsupported PE ARM64 reference changed the image")


@pytest.mark.integration
def test_pe_arm64_stack_strings_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, before = _copy_pinned_fixture(tmp_path)
    completed_writes = 0
    injected = False

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = StackStringsPass(
            {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal completed_writes, injected
            current = binary.read_bytes(address, len(data))
            if not injected and data != current:
                if completed_writes < _TRANSACTIONAL_SITE_WRITES_BEFORE_FAILURE:
                    completed_writes += 1
                    return original_write(address, data)
                injected = True
                expect(
                    len(data) >= _MINIMUM_PARTIAL_WRITE_BYTES,
                    "expected a multi-byte PE ARM64 stack-string write",
                )
                expect(original_write(address, data[: len(data) // 2]), "could not inject partial stack-string write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(
        completed_writes == _TRANSACTIONAL_SITE_WRITES_BEFORE_FAILURE and injected,
        "partial write did not fail after cave and literal writes",
    )
    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE ARM64 mutation records")
    expect(target.read_bytes() == before, "partial-write rollback changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_stack_strings_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target, before = _copy_pinned_fixture(tmp_path)
    validations: list[dict[str, Any]] = []
    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False)
        )
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the PE ARM64 stack-string rewrite")
    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "validator rejection retained PE ARM64 mutation records")
    expect(target.read_bytes() == before, "validator rejection changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_stack_strings_validation_exception_restores_full_image(tmp_path: Path) -> None:
    target, before = _copy_pinned_fixture(tmp_path)
    validations: list[dict[str, Any]] = []

    def raise_validation(_binary: Any, record: dict[str, Any]) -> Any:
        validations.append(record)
        raise RuntimeError("injected PE ARM64 stack-string validation error")

    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 4, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    mutation_pass.bind_runtime(validation_manager=SimpleNamespace(validate_mutation=raise_validation))
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not raise for the PE ARM64 stack-string rewrite")
    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "validator exception retained PE ARM64 mutation records")
    expect(target.read_bytes() == before, "validator exception changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_stack_strings_second_fixture_preserves_emulated_result(tmp_path: Path) -> None:
    target, before_bytes = _copy_pinned_fixture(tmp_path, _SECOND_FIXTURE, _SECOND_FIXTURE_SHA256)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name") == ".text")
        for address in (0x1000, 0x1018):
            binary.r2.cmd(f"af @ {pe_arm64_address(address, int(text['vaddr']))}")
        mutation_pass = StackStringsPass(
            {"probability": 1.0, "seed": 13, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    after_bytes = target.read_bytes()
    after = _run_image(after_bytes, sections)
    expect(result["strings_transformed"] == 1, result)
    expect(_SECOND_STRING not in after_bytes, "independent fixture retained its plaintext literal")
    expect(after[0] == sum(_SECOND_STRING), f"independent fixture output changed: {after}")
    expect(after[1:] == _run_image(before_bytes, sections)[1:], f"independent fixture ABI state changed: {after}")


@pytest.mark.integration
def test_pe_arm64_stack_strings_second_fixture_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target, before = _copy_pinned_fixture(tmp_path, _SECOND_FIXTURE, _SECOND_FIXTURE_SHA256)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = StackStringsPass(
            {"probability": 0.0, "seed": 13, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "independent probability-zero run retained records")
    expect(target.read_bytes() == before, "independent probability-zero run changed the image")


@pytest.mark.integration
def test_pe_arm64_stack_strings_second_fixture_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, before = _copy_pinned_fixture(tmp_path, _SECOND_FIXTURE, _SECOND_FIXTURE_SHA256)
    completed_writes = 0
    injected = False
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = StackStringsPass(
            {"probability": 1.0, "seed": 13, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
        )
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal completed_writes, injected
            current = binary.read_bytes(address, len(data))
            if not injected and data != current:
                if completed_writes < _TRANSACTIONAL_SITE_WRITES_BEFORE_FAILURE:
                    completed_writes += 1
                    return original_write(address, data)
                injected = True
                expect(len(data) >= _MINIMUM_PARTIAL_WRITE_BYTES, "expected a multi-byte PE ARM64 stack write")
                expect(original_write(address, data[: len(data) // 2]), "could not inject partial stack write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(completed_writes == _TRANSACTIONAL_SITE_WRITES_BEFORE_FAILURE and injected)
    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "independent rollback retained mutation records")
    expect(target.read_bytes() == before, "independent rollback changed the complete image")


@pytest.mark.integration
def test_pe_arm64_stack_strings_second_fixture_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    target, before = _copy_pinned_fixture(tmp_path, _SECOND_FIXTURE, _SECOND_FIXTURE_SHA256)
    validations: list[dict[str, Any]] = []
    mutation_pass = StackStringsPass(
        {"probability": 1.0, "seed": 13, "encoding": EncodingScheme.XOR_SINGLE, "interleave_junk": False}
    )
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False)
        )
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validations, "validator did not inspect the independent rewrite")
    expect(result["strings_transformed"] == 0, result)
    expect(not mutation_pass.get_records(), "independent validator rejection retained mutation records")
    expect(target.read_bytes() == before, "independent validator rejection changed the full image")
