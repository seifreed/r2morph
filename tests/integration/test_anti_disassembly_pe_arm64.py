"""Bounded emulated evidence for PE ARM64 anti-disassembly."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.anti_disassembly import AntiDisassemblyPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.pe_arm64_addresses import pe_arm64_address, pe_arm64_rva

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "anti_disassembly_pe_arm64.exe"
_FIXTURE_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "anti_disassembly_pe_arm64.s"
_FIXTURE_SHA256 = "0949b90a886532b02e5a9d7cac25ced5e275fc66329fd3bbcaad821442507abc"
_CODE_BASE = 0x100000
_STACK_BASE = 0x200000
_STACK_SIZE = 0x1000
_ENTRY_ADDRESS = 0x1000
_TEXT_RVA = 0x1000
_PATCH_ADDRESS = _ENTRY_ADDRESS + 4
_ORIGINAL_BYTES = bytes.fromhex("1f2003d51f2003d5")
_PATCH_BYTES = bytes.fromhex("02000014c0035fd6")
_ARM64_INSTRUCTION_SIZE_BYTES = 4
_ENTRY_WRAPPER_RVA = 0x1040
_ENTRY_WRAPPER_INPUT = 42
_ENTRY_WRAPPER_RESULT = 45
_ENTRY_WRAPPER_SIZE_BYTES = 5 * _ARM64_INSTRUCTION_SIZE_BYTES
_MAX_NORMAL_PROCESS_EXIT = 0xC0000000


def _require_native_windows_arm64() -> None:
    if os.environ.get("R2MORPH_EXPECT_PE_ARM64_NATIVE") != "1":
        pytest.skip("requires the dedicated native Windows ARM64 runner")
    expect(platform.system() == "Windows" and os.environ.get("R2MORPH_RUNNER_ARCH") == "ARM64")


def _run_native(target: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([str(target)], capture_output=True, timeout=10, check=False)  # noqa: S603


def _expect_normal_process_exit(result: subprocess.CompletedProcess[bytes]) -> None:
    expect(
        0 <= result.returncode < _MAX_NORMAL_PROCESS_EXIT,
        f"PE ARM64 fixture did not exit normally: {result.returncode:#x}",
    )


def _install_deterministic_entry_wrapper(target: Path) -> tuple[int, bytes]:
    image = bytearray(target.read_bytes())
    pe_offset = struct.unpack_from("<I", image, 0x3C)[0]

    with Binary(target, writable=True) as binary:
        binary.analyze("aa")
        architecture = binary.get_arch_info()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_vaddr = int(text["vaddr"])
        text_rva = pe_arm64_rva(text_vaddr)
        wrapper_address = pe_arm64_address(_ENTRY_WRAPPER_RVA, text_vaddr, text_rva)
        target_address = pe_arm64_address(_ENTRY_ADDRESS, text_vaddr, text_rva)
        expect(architecture.get("format") == "PE32+" and architecture.get("machine") == "ARM64", architecture)
        expect(text_rva == _TEXT_RVA, f"unexpected PE ARM64 .text RVA: {text_rva:#x}")
        expect(
            text_rva + int(text["size"]) >= _ENTRY_WRAPPER_RVA + _ENTRY_WRAPPER_SIZE_BYTES,
            "entry wrapper does not fit in .text",
        )
        instructions = (
            binary.assemble("stp x29, x30, [sp, #-16]!", wrapper_address),
            binary.assemble(f"mov w0, #{_ENTRY_WRAPPER_INPUT}", wrapper_address + _ARM64_INSTRUCTION_SIZE_BYTES),
            binary.assemble(f"bl 0x{target_address:x}", wrapper_address + 2 * _ARM64_INSTRUCTION_SIZE_BYTES),
            binary.assemble("ldp x29, x30, [sp], #16", wrapper_address + 3 * _ARM64_INSTRUCTION_SIZE_BYTES),
            binary.assemble("ret", wrapper_address + 4 * _ARM64_INSTRUCTION_SIZE_BYTES),
        )
        expect(
            all(instruction and len(instruction) == _ARM64_INSTRUCTION_SIZE_BYTES for instruction in instructions),
            instructions,
        )
        wrapper = b"".join(instruction for instruction in instructions if instruction is not None)
        expect(binary.write_bytes(wrapper_address, wrapper), "could not write deterministic PE ARM64 entry wrapper")
        binary.save()

    image = bytearray(target.read_bytes())
    struct.pack_into("<I", image, pe_offset + 24 + 16, _ENTRY_WRAPPER_RVA)
    target.write_bytes(image)
    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "deterministic PE ARM64 wrapper is invalid")
    return wrapper_address, wrapper


def _run(code: bytes, function_offset: int, value: int, nzcv: int) -> tuple[Any, ...]:
    code_map_size = ((len(code) + 0xFFF) // 0x1000 + 1) * 0x1000
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE_BASE, code_map_size, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, UC_PROT_ALL)
    stack_start = _STACK_BASE + 0x700
    stack_before = bytes(range(64))
    emulator.mem_write(stack_start, stack_before)
    stop = _CODE_BASE + code_map_size - 4
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index * 0x11)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv << 28)
    emulator.emu_start(_CODE_BASE + function_offset, stop, count=32)
    expect(emulator.reg_read(arm64_const.UC_ARM64_REG_PC) == stop)
    expect(emulator.reg_read(arm64_const.UC_ARM64_REG_SP) == _STACK_BASE + 0x800)
    expect(emulator.reg_read(arm64_const.UC_ARM64_REG_X30) == stop)
    return (
        tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)),
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        bytes(emulator.mem_read(stack_start, len(stack_before))),
    )


@pytest.mark.integration
def test_pe_arm64_anti_disassembly_preserves_full_state(tmp_path: Path) -> None:
    original = _FIXTURE.read_bytes()
    expect(_FIXTURE_SOURCE.is_file() and hashlib.sha256(original).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        arch_info = binary.get_arch_info()
        functions = binary.get_functions()
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text["vaddr"])
        text_bytes = binary.read_bytes(text_start, int(text["size"]))
        function = next(function for function in functions if pe_arm64_rva(int(function["addr"])) == _ENTRY_ADDRESS)
        before = [
            _run(text_bytes, int(function["addr"]) - text_start, value, flags)
            for value in (0, 1, 0x12345678, 0xFFFFFFFF)
            for flags in range(16)
        ]
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        updated_text = binary.read_bytes(text_start, int(text["size"]))
        support = mutation_pass.get_support()
        binary.save()

    updated = target.read_bytes()
    changed = {
        offset
        for offset, (before_byte, after_byte) in enumerate(zip(original, updated, strict=True))
        if before_byte != after_byte
    }
    patch_address = pe_arm64_address(_PATCH_ADDRESS, text_start)
    file_patch_start = int(text["paddr"]) + patch_address - text_start
    after = [
        _run(updated_text, int(function["addr"]) - text_start, value, flags)
        for value in (0, 1, 0x12345678, 0xFFFFFFFF)
        for flags in range(16)
    ]
    expect(arch_info == {"arch": "arm", "bits": 64, "endian": "little", "format": "PE32+", "machine": "ARM64"})
    expect(support.supports("PE", "arm64"), support)
    expect(result["total_injections"] == 1 and len(records) == 1, result)
    expect(pe_arm64_rva(records[0]["start_address"]) == _PATCH_ADDRESS)
    expect(records[0]["original_bytes"] == _ORIGINAL_BYTES.hex())
    expect(records[0]["mutated_bytes"] == _PATCH_BYTES.hex())
    expect(before == after, "the branch-over-decoy changed architectural state")
    expect([state[0][0] for state in after[::16]] == [3, 4, 0x1234567B, 0x100000002])
    expect(changed == set(range(file_patch_start, file_patch_start + len(_PATCH_BYTES))))
    expect(len(original) == len(updated))


@pytest.mark.integration
def test_pe_arm64_anti_disassembly_rejects_non_nop_bytes_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        patch_address = pe_arm64_address(_PATCH_ADDRESS, int(text["vaddr"]))
        expect(binary.write_bytes(patch_address + 4, bytes.fromhex("e10301aa")))
        binary.save()

    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "max_functions": 1, "seed": 4}).apply(
            binary
        )
        binary.save()

    expect(result["total_injections"] == 0)
    expect(target.read_bytes() == before, "unsupported bytes were modified")


@pytest.mark.integration
def test_pe_arm64_anti_disassembly_rejects_xref_into_decoy_without_writes(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    before = target.read_bytes()
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text["vaddr"])
        entry_address = pe_arm64_address(_ENTRY_ADDRESS, text_start)
        decoy_address = pe_arm64_address(_PATCH_ADDRESS + 4, text_start)
        binary.r2.cmd(f"s {entry_address}; ax {decoy_address}")
        expect(binary.r2.cmdj(f"axtj @ {decoy_address}"), "fixture must expose a reference to the decoy")
        result = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "max_functions": 1, "seed": 4}).apply(
            binary
        )
        binary.save()

    expect(result["total_injections"] == 0)
    expect(target.read_bytes() == before, "referenced decoy bytes were modified")


@pytest.mark.integration
def test_pe_arm64_anti_disassembly_probability_zero_preserves_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(item for item in binary.get_functions() if pe_arm64_rva(int(item["addr"])) == _ENTRY_ADDRESS)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        mutation_pass = AntiDisassemblyPass({"probability": 0.0, "max_injections": 1, "seed": 4})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["total_injections"] == 0, f"probability=0 injected a PE ARM64 decoy: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARM64 anti-disassembly records")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_anti_disassembly_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    write_state: dict[str, int] = {}

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(item for item in binary.get_functions() if pe_arm64_rva(int(item["addr"])) == _ENTRY_ADDRESS)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
        original_write = binary.write_bytes

        def partial_write(address: int, data: bytes) -> bool:
            if data == _PATCH_BYTES and not write_state:
                write_state["address"] = address
                expect(original_write(address, data[:4]), "could not inject the partial PE ARM64 decoy write")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(write_state, "fixture did not exercise a partial PE ARM64 decoy write")
    expect(result["total_injections"] == 0, f"partial PE ARM64 decoy was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE ARM64 records")
    expect(target.read_bytes() == original_image, "partial-write rollback changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_anti_disassembly_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validation_calls: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(item for item in binary.get_functions() if pe_arm64_rva(int(item["addr"])) == _ENTRY_ADDRESS)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validation_calls.append(record)
                or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "PE ARM64 anti-disassembly did not reach validator rejection")
    expect(result["total_injections"] == 0, f"rejected PE ARM64 decoy was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained PE ARM64 records")
    expect(target.read_bytes() == original_image, "validator rejection changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_anti_disassembly_preserves_native_process_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_windows_arm64()
    expect(_FIXTURE_SOURCE.is_file() and hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    wrapper_address, wrapper = _install_deterministic_entry_wrapper(target)
    original_image = target.read_bytes()
    with Binary(target) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text["vaddr"])
        original_text = binary.read_bytes(text_start, int(text["size"]))
    original_state = _run(original_text, wrapper_address - text_start, 0, 0xA)
    original = _run_native(target)
    _expect_normal_process_exit(original)
    expect(original.returncode == _ENTRY_WRAPPER_RESULT and original.stdout == original.stderr == b"", original)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(item for item in binary.get_functions() if pe_arm64_rva(int(item["addr"])) == _ENTRY_ADDRESS)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        mutation_pass = AntiDisassemblyPass({"probability": 1.0, "max_injections": 1, "seed": 4})
        result = mutation_pass.apply(binary)
        records = mutation_pass.get_records()

    handler = PEHandler(target)
    expect(handler.fix_checksum() and handler.validate_integrity()[0], "mutated PE ARM64 image failed integrity checks")
    with Binary(target) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text["vaddr"])
        mutated_text = binary.read_bytes(text_start, int(text["size"]))
        expect(
            binary.read_bytes(wrapper_address, len(wrapper)) == wrapper,
            "anti-disassembly changed the entry wrapper",
        )
    mutated_state = _run(mutated_text, wrapper_address - text_start, 0, 0xA)
    mutated = _run_native(target)
    _expect_normal_process_exit(mutated)
    expect(
        result["total_injections"] == 1
        and len(records) == 1
        and records[0].original_bytes == _ORIGINAL_BYTES.hex()
        and records[0].mutated_bytes == _PATCH_BYTES.hex()
        and target.read_bytes() != original_image
        and original_state == mutated_state
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (_ENTRY_WRAPPER_RESULT, b"", b""),
        {
            "total_injections": result["total_injections"],
            "original": (original.returncode, original.stdout, original.stderr),
            "mutated": (mutated.returncode, mutated.stdout, mutated.stderr),
        },
    )
