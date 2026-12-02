"""Regression coverage for ELF runtime-boundary emulation."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from r2morph.core.binary import Binary
from r2morph.mutations.code_virtualization import CodeVirtualizationPass
from tests.integration.elf_emulator import _syscall_hook, _TraceState, _unicorn, _x86_const, emulate_exit_code
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1].parent / "fixtures" / "dataset" / "elf_vm_tls_x86_64"
_DATASET = _FIXTURE.parent
_EXECUTABLE_ELF_FIXTURES = tuple(
    path
    for path in sorted(_DATASET.glob("elf_*_x86_64"))
    if path.is_file() and path.read_bytes().startswith(b"\x7fELF")
)
_GS_FIXTURE = Path(__file__).resolve().parents[1].parent / "fixtures" / "dataset" / "elf_vm_gs_tls_x86_64"
_GS_INDEXED_FIXTURE = Path(__file__).resolve().parents[1].parent / "fixtures" / "dataset" / "elf_vm_gs_tlsidxnb_x86_64"
_SYSCALL_FIXTURE = Path(__file__).resolve().parents[1].parent / "fixtures" / "dataset" / "elf_vm_syscall_x86_64"
_EXPECTED_EXIT_CODE = 45
_EXPECTED_GS_EXIT_CODE = 46
_EXPECTED_SYSCALL_EXIT_CODE = 47
_EXPECTED_EXIT_GROUP_CODE = 0x47

pytestmark = pytest.mark.integration


def test_elf_emulator_models_tls_initialization_and_exit() -> None:
    expect(emulate_exit_code(_FIXTURE) == _EXPECTED_EXIT_CODE)


@pytest.mark.parametrize("fixture", _EXECUTABLE_ELF_FIXTURES, ids=lambda path: path.name)
def test_elf_emulator_reaches_exit_for_repository_fixture(fixture: Path) -> None:
    expect(emulate_exit_code(fixture) is not None, f"emulator did not reach exit for {fixture.name}")


def test_elf_emulator_preserves_tls_after_virtualization(tmp_path: Path) -> None:
    mutated = tmp_path / "mutated"
    shutil.copyfile(_FIXTURE, mutated)
    binary = Binary(mutated, writable=True)
    binary.open()
    try:
        CodeVirtualizationPass(config={"probability": 1.0, "seed": 20260827}).apply(binary)
        binary.save()
    finally:
        binary.close()
    expect(emulate_exit_code(mutated) == _EXPECTED_EXIT_CODE)


def test_elf_emulator_models_gs_initialization_and_exit() -> None:
    expect(emulate_exit_code(_GS_FIXTURE) == _EXPECTED_GS_EXIT_CODE)


def test_elf_emulator_preserves_gs_after_virtualization(tmp_path: Path) -> None:
    mutated = tmp_path / "mutated-gs"
    shutil.copyfile(_GS_FIXTURE, mutated)
    binary = Binary(mutated, writable=True)
    binary.open()
    try:
        CodeVirtualizationPass(config={"probability": 1.0, "seed": 20260827}).apply(binary)
        binary.save()
    finally:
        binary.close()
    expect(emulate_exit_code(mutated) == _EXPECTED_GS_EXIT_CODE)


def test_elf_emulator_preserves_gs_no_base_indexed_access_after_virtualization(tmp_path: Path) -> None:
    mutated = tmp_path / "mutated-gs-indexed"
    shutil.copyfile(_GS_INDEXED_FIXTURE, mutated)
    binary = Binary(mutated, writable=True)
    binary.open()
    try:
        stats = CodeVirtualizationPass(config={"probability": 1.0, "seed": 20260827}).apply(binary)
        binary.save()
    finally:
        binary.close()
    expect(stats["functions_virtualized"] >= 1)
    expect(emulate_exit_code(mutated) == _EXPECTED_GS_EXIT_CODE)


def test_elf_emulator_models_returning_syscall_and_exit() -> None:
    expect(emulate_exit_code(_SYSCALL_FIXTURE) == _EXPECTED_SYSCALL_EXIT_CODE)


def test_elf_emulator_models_exit_group_syscall() -> None:
    emulator = _unicorn.Uc(_unicorn.UC_ARCH_X86, _unicorn.UC_MODE_64)
    emulator.mem_map(0x1000, 0x1000)
    emulator.mem_write(0x1000, b"\x0f\x05")
    state = _TraceState()
    emulator.reg_write(_x86_const.UC_X86_REG_RAX, 231)
    emulator.reg_write(_x86_const.UC_X86_REG_RDI, 0x147)
    emulator.hook_add(
        _unicorn.UC_HOOK_INSN,
        _syscall_hook(state, set()),
        None,
        1,
        0,
        _x86_const.UC_X86_INS_SYSCALL,
    )

    emulator.emu_start(0x1000, 0x1002)

    expect(
        state.captured["code"] == _EXPECTED_EXIT_GROUP_CODE,
        "exit_group did not capture the low-byte exit status",
    )


def test_elf_emulator_preserves_returning_syscall_after_virtualization(tmp_path: Path) -> None:
    mutated = tmp_path / "mutated-syscall"
    shutil.copyfile(_SYSCALL_FIXTURE, mutated)
    binary = Binary(mutated, writable=True)
    binary.open()
    try:
        stats = CodeVirtualizationPass(config={"probability": 1.0, "seed": 20260827}).apply(binary)
        binary.save()
    finally:
        binary.close()
    expect(stats["functions_virtualized"] >= 1)
    expect(emulate_exit_code(mutated) == _EXPECTED_SYSCALL_EXIT_CODE)
