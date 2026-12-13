"""Bounded emulated evidence for PE ARM64 opaque predicates."""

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
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_NZCV,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X16,
    UC_ARM64_REG_X30,
)

from r2morph.core.binary import Binary
from r2morph.mutations.opaque_predicates import OpaquePredicatePass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect
from tests.utils.pe_arm64_addresses import pe_arm64_address, pe_arm64_rva

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_opaque_predicates.exe"
_FIXTURE_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_opaque_predicates.s"
_FIXTURE_SHA256 = "7eff139c6913302ae43480ee7cf590af52a895304a6d0a593c0d0e5f8ffef860"
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
_PAGE_SIZE = 0x1000
_ARM64_BITS = 64
_ARM64_INSTRUCTION_SIZE_BYTES = 4
_ARM64_PREDICATE_CAVE_SIZE_BYTES = 24
_EXPECTED_MUTATION_COUNT = 2
_TARGET_FUNCTION_RVAS = {0x1000, 0x1018}
_TEXT_RVA = 0x1000
_ENTRY_WRAPPER_RVA = 0x1120
_ENTRY_WRAPPER_INPUT = 42
_ENTRY_WRAPPER_RESULT = 43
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
        target_address = pe_arm64_address(min(_TARGET_FUNCTION_RVAS), text_vaddr, text_rva)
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


def _target_functions(binary: Binary) -> list[dict[str, Any]]:
    text = next(section for section in binary.get_sections() if section.get("name") == ".text")
    text_start = int(text["vaddr"])
    for address in _TARGET_FUNCTION_RVAS:
        binary.r2.cmd(f"af @ {pe_arm64_address(address, text_start)}")
    return [
        function
        for function in (binary.r2.cmdj("aflj") or [])
        if pe_arm64_rva(int(function["addr"])) in _TARGET_FUNCTION_RVAS
    ]


def _run_arm64_function(code: bytes, function_offset: int, x0: int, x16: int) -> tuple[int, ...]:
    code_map_size = ((len(code) + _PAGE_SIZE - 1) // _PAGE_SIZE + 1) * _PAGE_SIZE
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE_BASE, code_map_size, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, _PAGE_SIZE, UC_PROT_ALL)
    stop = _CODE_BASE + code_map_size - _ARM64_INSTRUCTION_SIZE_BYTES
    emulator.reg_write(UC_ARM64_REG_SP, _STACK_BASE + _PAGE_SIZE - 16)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X0, x0)
    emulator.reg_write(UC_ARM64_REG_X1, 0xFEDCBA9876543210)
    emulator.reg_write(UC_ARM64_REG_X16, x16)
    emulator.reg_write(UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.emu_start(_CODE_BASE + function_offset, stop, count=256)
    expect(emulator.reg_read(UC_ARM64_REG_PC) == stop, "ARM64 wrapper/function path did not return to sentinel")
    expect(
        emulator.reg_read(UC_ARM64_REG_SP) == _STACK_BASE + _PAGE_SIZE - 16,
        "ARM64 wrapper/function path did not restore aligned SP",
    )
    expect(emulator.reg_read(UC_ARM64_REG_X30) == stop, "ARM64 wrapper/function path did not restore LR")
    return tuple(
        emulator.reg_read(register)
        for register in (
            UC_ARM64_REG_X0,
            UC_ARM64_REG_X1,
            UC_ARM64_REG_X16,
            UC_ARM64_REG_SP,
            UC_ARM64_REG_X30,
            UC_ARM64_REG_NZCV,
            UC_ARM64_REG_PC,
        )
    )


@pytest.mark.integration
def test_pe_arm64_opaque_predicates_preserve_emulated_observables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _FIXTURE.read_bytes()
    expect(hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256, "PE ARM64 fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        functions = _target_functions(binary)
        expect(
            {pe_arm64_rva(int(function["addr"])) for function in functions} == _TARGET_FUNCTION_RVAS,
            functions,
        )
        monkeypatch.setattr(OpaquePredicatePass, "_sample_functions", staticmethod(lambda _functions: functions))
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text["vaddr"])
        text_bytes = binary.read_bytes(text_start, int(text["size"]))
        inputs = ((0, 0x1234567890ABCDEF), (1, 0xDEADBEEF12345678), (0xFFFFFFFF, 0xFFFFFFFF00000001))
        before = [
            [_run_arm64_function(text_bytes, int(function["addr"]) - text_start, *values) for values in inputs]
            for function in functions[:2]
        ]

        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261205})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(text_start, int(text["size"]))
        after = [
            [_run_arm64_function(mutated_text, int(function["addr"]) - text_start, *values) for values in inputs]
            for function in functions[:2]
        ]
        support = mutation_pass.get_support()
        binary.save()

    final = target.read_bytes()
    changed_offsets = {offset for offset, (old, new) in enumerate(zip(source, final, strict=False)) if old != new}
    text_file_start = int(text["paddr"])
    text_file_end = text_file_start + int(text["size"])
    expected_changed_offsets: set[int] = set()
    for record in records:
        patch_start = text_file_start + int(record["start_address"]) - text_start
        cave_start = text_file_start + int(record["metadata"]["cave_address"]) - text_start
        expected_changed_offsets.update(range(patch_start, patch_start + _ARM64_INSTRUCTION_SIZE_BYTES))
        expected_changed_offsets.update(range(cave_start, cave_start + _ARM64_PREDICATE_CAVE_SIZE_BYTES))
    with Binary(target) as reopened:
        reopened.analyze("aa")
        reopened_architecture = reopened.get_arch_info()

    checks = {
        "pinned PE32+ ARM64 fixture": hashlib.sha256(source).hexdigest() == _FIXTURE_SHA256
        and _FIXTURE_SOURCE.is_file()
        and architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS
        and architecture["endian"] == "little",
        "both predicate types applied": result["mutations_applied"] == _EXPECTED_MUTATION_COUNT
        and {record["metadata"]["predicate_type"] for record in records} == {"always_true", "always_false"},
        "two block-entry NOPs replaced by one fixed-width B each": len(records) == _EXPECTED_MUTATION_COUNT
        and all(len(bytes.fromhex(record["original_bytes"])) == _ARM64_INSTRUCTION_SIZE_BYTES for record in records)
        and all(
            record["original_bytes"] == "1f2003d5"
            and record["mutated_bytes"]
            == OpaquePredicatePass._arm64_branch(
                int(record["metadata"]["cave_address"]), int(record["start_address"])
            ).hex()
            for record in records
        ),
        "changes confined to executable .text and their caves": changed_offsets
        and all(text_file_start <= offset < text_file_end for offset in changed_offsets)
        and changed_offsets.issubset(expected_changed_offsets)
        and "x" in str(text.get("perm", ""))
        and all(
            text_start <= int(record["metadata"]["cave_address"])
            and int(record["metadata"]["cave_address"]) + _ARM64_PREDICATE_CAVE_SIZE_BYTES
            <= text_start + int(text["size"])
            for record in records
        )
        and all(
            any(
                source[offset] != final[offset]
                for offset in range(
                    text_file_start + int(record["start_address"]) - text_start,
                    text_file_start + int(record["start_address"]) - text_start + _ARM64_INSTRUCTION_SIZE_BYTES,
                )
            )
            and any(
                source[offset] != final[offset]
                for offset in range(
                    text_file_start + int(record["metadata"]["cave_address"]) - text_start,
                    text_file_start
                    + int(record["metadata"]["cave_address"])
                    - text_start
                    + _ARM64_PREDICATE_CAVE_SIZE_BYTES,
                )
            )
            for record in records
        ),
        "ARM64 registers, SP, LR, NZCV, PC, and results match": before == after,
        "PE headers, layout, and architecture preserved": len(source) == len(final)
        and source[:text_file_start] == final[:text_file_start]
        and reopened_architecture["format"] == "PE32+"
        and reopened_architecture["machine"] == "ARM64",
        "PE ARM64 support is declared": support.supports("PE", "arm64"),
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})


@pytest.mark.integration
def test_pe_arm64_opaque_predicates_reject_when_no_block_starts_with_nop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        for function in _target_functions(binary):
            address = int(function["addr"])
            binary.write_bytes(address, binary.assemble("mov w0, #7", address))
        unsupported = target.read_bytes()
        result = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261205}).apply(
            binary
        )
        binary.save()

    expect(result["mutations_applied"] == 0 and target.read_bytes() == unsupported, result)


@pytest.mark.integration
def test_pe_arm64_opaque_predicates_probability_zero_preserves_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        functions = _target_functions(binary)
        expect(functions, "fixture did not expose the bounded opaque-predicate functions")
        monkeypatch.setattr(OpaquePredicatePass, "_sample_functions", staticmethod(lambda _functions: functions[:1]))
        mutation_pass = OpaquePredicatePass({"probability": 0.0, "max_predicates_per_function": 1, "seed": 20261205})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied PE ARM64 predicates: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained PE ARM64 predicate records")
    expect(target.read_bytes() == original_image, "probability=0 changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_opaque_predicates_partial_write_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        functions = _target_functions(binary)
        expect(functions, "fixture did not expose the bounded opaque-predicate functions")
        monkeypatch.setattr(OpaquePredicatePass, "_sample_functions", staticmethod(lambda _functions: functions[:1]))
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261205})
        original_write = binary.write_bytes
        failed_once = False

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal failed_once
            if not failed_once:
                expect(
                    len(data) > _ARM64_INSTRUCTION_SIZE_BYTES,
                    f"expected a multi-instruction PE ARM64 cave payload, got {data.hex()}",
                )
                failed_once = True
                expect(
                    original_write(address, data[:_ARM64_INSTRUCTION_SIZE_BYTES]),
                    "could not inject a partial PE ARM64 predicate write",
                )
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(failed_once, "PE ARM64 opaque predicate did not exercise partial-write rollback")
    expect(result["mutations_applied"] == 0, f"partial PE ARM64 predicate was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained PE ARM64 predicate records")
    expect(target.read_bytes() == original_image, "partial write changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_opaque_predicates_validation_rejection_restores_full_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_image = target.read_bytes()
    validation_calls: list[dict[str, Any]] = []

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        functions = _target_functions(binary)
        expect(functions, "fixture did not expose the bounded opaque-predicate functions")
        monkeypatch.setattr(OpaquePredicatePass, "_sample_functions", staticmethod(lambda _functions: functions[:1]))
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261205})
        mutation_pass.bind_runtime(
            validation_manager=SimpleNamespace(
                capture_structural_baseline=lambda *_args: {},
                validate_mutation=lambda _binary, record: validation_calls.append(record)
                or SimpleNamespace(passed=False),
            )
        )
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "PE ARM64 predicate did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"rejected PE ARM64 predicates were counted: {result!r}")
    expect(not mutation_pass.get_records(), "validator rejection retained PE ARM64 predicate records")
    expect(target.read_bytes() == original_image, "validator rejection changed the complete PE ARM64 image")


@pytest.mark.integration
def test_pe_arm64_opaque_predicates_preserve_native_process_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_native_windows_arm64()
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256)
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    wrapper_address, wrapper = _install_deterministic_entry_wrapper(target)
    original_image = target.read_bytes()
    with Binary(target) as binary:
        binary.analyze("aa")
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_start = int(text["vaddr"])
        original_text = binary.read_bytes(text_start, int(text["size"]))
    original_state = _run_arm64_function(original_text, wrapper_address - text_start, 0, 0x1234)
    original = _run_native(target)
    _expect_normal_process_exit(original)
    expect(original.returncode == _ENTRY_WRAPPER_RESULT and original.stdout == original.stderr == b"", original)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        functions = _target_functions(binary)
        expect(functions, "fixture did not expose the bounded opaque-predicate functions")
        monkeypatch.setattr(OpaquePredicatePass, "_sample_functions", staticmethod(lambda _functions: functions))
        mutation_pass = OpaquePredicatePass({"probability": 1.0, "max_predicates_per_function": 1, "seed": 20261205})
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
            "opaque predicate changed the entry wrapper",
        )
    mutated_state = _run_arm64_function(mutated_text, wrapper_address - text_start, 0, 0x1234)
    mutated = _run_native(target)
    _expect_normal_process_exit(mutated)
    expect(
        result["mutations_applied"] == _EXPECTED_MUTATION_COUNT
        and len(records) == _EXPECTED_MUTATION_COUNT
        and target.read_bytes() != original_image
        and original_state == mutated_state
        and (original.returncode, original.stdout, original.stderr)
        == (mutated.returncode, mutated.stdout, mutated.stderr)
        == (_ENTRY_WRAPPER_RESULT, b"", b""),
        {
            "mutations_applied": result["mutations_applied"],
            "original": (original.returncode, original.stdout, original.stderr),
            "mutated": (mutated.returncode, mutated.stdout, mutated.stderr),
        },
    )
