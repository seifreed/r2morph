"""Bounded ELF AArch64 evidence for data-flow register substitutions."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const
from unicorn.arm64_const import UC_ARM64_REG_NZCV, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30

from r2morph.core.binary import Binary
from r2morph.mutations.data_flow_mutation import DataFlowMutationPass
from r2morph.session import MorphSession
from tests.utils.assertions import expect
from tests.utils.llvm import find_llvm_tool
from tests.utils.process import run_command

_PAGE_SIZE = 0x1000
_GPR_IDS = tuple(getattr(arm64_const, f"UC_ARM64_REG_X{index}") for index in range(31))
_INPUTS = (0, 1, 0x123456789ABCDEF0)
_NZCV_VALUES = (0x00000000, 0x20000000, 0x40000000, 0x80000000, 0xF0000000)
_FUNCTIONS = """.text
.global _start
.type _start,%function
_start:
    b .
.size _start, .-_start

.global transform
.type transform,%function
transform:
    mov x9, x0
    add x0, x0, #7
    ret
.size transform, .-transform

.global branchy
.type branchy,%function
branchy:
    mov x9, x0
    cbz x0, .Lbranch_return
    add x0, x0, #1
.Lbranch_return:
    ret
.size branchy, .-branchy

.global memory_access
.type memory_access,%function
memory_access:
    mov x9, x0
    str x0, [sp, #-16]!
    ldr x0, [sp], #16
    ret
.size memory_access, .-memory_access
"""


def _build_arm64_elf(tmp_path: Path) -> Path:
    source = tmp_path / "data_flow_arm64.s"
    object_file = tmp_path / "data_flow_arm64.o"
    binary_path = tmp_path / "data_flow_arm64.elf"
    source.write_text(_FUNCTIONS, encoding="ascii")

    cross_compiler = shutil.which("aarch64-linux-gnu-gcc")
    if cross_compiler:
        run_command(
            [cross_compiler, "-nostdlib", "-static", "-Wl,-e,_start", "-x", "assembler", "-o", binary_path, source],
            check=True,
            text=True,
        )
        return binary_path

    clang, linker = shutil.which("clang"), find_llvm_tool("ld.lld")
    if clang is None or linker is None:
        missing = [name for name, tool in (("clang", clang), ("ld.lld", linker)) if tool is None]
        pytest.skip(f"AArch64 ELF fixture requires a cross compiler or missing tools: {', '.join(missing)}")
    run_command(
        [clang, "--target=aarch64-linux-gnu", "-c", str(source), "-o", str(object_file)],
        check=True,
        text=True,
    )
    run_command(
        [linker, "-m", "aarch64elf", "--image-base=0", "-e", "_start", str(object_file), "-o", str(binary_path)],
        check=True,
        text=True,
    )
    return binary_path


def _run_arm64_function(code: bytes, address: int, value: int, nzcv: int = 0xA0000000) -> tuple[Any, ...]:
    page = address & ~(_PAGE_SIZE - 1)
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    stop = page + 3 * _PAGE_SIZE
    for index, register in enumerate(_GPR_IDS):
        emulator.reg_write(register, (0x1010101010101010 * (index + 1)) & 0xFFFFFFFFFFFFFFFF)
    emulator.reg_write(UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X0, value & 0xFFFFFFFFFFFFFFFF)
    emulator.reg_write(UC_ARM64_REG_NZCV, nzcv)
    emulator.emu_start(address, stop, count=256)
    return (
        emulator.reg_read(UC_ARM64_REG_X0),
        tuple(emulator.reg_read(register) for register in _GPR_IDS[19:30]),
        emulator.reg_read(UC_ARM64_REG_SP),
        emulator.reg_read(UC_ARM64_REG_X30),
        emulator.reg_read(UC_ARM64_REG_NZCV),
        emulator.reg_read(UC_ARM64_REG_PC),
    )


def _run_all_arm64_states(code: bytes, address: int) -> list[tuple[Any, ...]]:
    return [_run_arm64_function(code, address, value, nzcv) for value in _INPUTS for nzcv in _NZCV_VALUES]


def _find_transform(binary: Binary) -> dict[str, Any]:
    return next(
        function for function in binary.get_functions() if function.get("name") in {"transform", "sym.transform"}
    )


def _copy_arm64_elf(tmp_path: Path) -> tuple[Path, bytes, int, int, list[tuple[Any, ...]]]:
    source = _build_arm64_elf(tmp_path)
    target = tmp_path / "data_flow_arm64_copy.elf"
    original_bytes = source.read_bytes()
    target.write_bytes(original_bytes)
    with Binary(target) as binary:
        binary.analyze("aaa")
        function = _find_transform(binary)
        address, size = int(function["addr"]), int(function["size"])
        code = binary.read_bytes(address, size)
    return target, original_bytes, address, size, _run_all_arm64_states(code, address)


@pytest.mark.integration
def test_elf_arm64_data_flow_mutates_only_supported_leaf_and_preserves_semantics(tmp_path: Path) -> None:
    binary_path = _build_arm64_elf(tmp_path)
    original_image = binary_path.read_bytes()
    with Binary(binary_path, writable=True) as binary:
        binary.analyze("aaa")
        symbols = {
            item["name"]: (int(item["vaddr"]), int(item["size"]))
            for item in binary.r2.cmdj("isj")
            if item.get("name") in {"transform", "branchy", "memory_access"}
        }
        expect(set(symbols) == {"transform", "branchy", "memory_access"}, f"symbols={symbols}")
        address, size = symbols["transform"]
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        text_file_start = int(text["paddr"])
        text_file_end = text_file_start + int(text["size"])
        function_file_start = text_file_start + address - int(text["vaddr"])
        function_file_end = function_file_start + size
        original = binary.read_bytes(address, size)
        before = _run_all_arm64_states(original, address)
        rejected_code = {
            name: binary.read_bytes(function_address, function_size)
            for name, (function_address, function_size) in symbols.items()
            if name != "transform"
        }

        result = DataFlowMutationPass({"probability": 1.0, "max_mutations_per_function": 5, "seed": 20261206}).apply(
            binary
        )
        mutated = binary.read_bytes(address, size)
        after = _run_all_arm64_states(mutated, address)
        rejected_after = {
            name: binary.read_bytes(function_address, function_size)
            for name, (function_address, function_size) in symbols.items()
            if name != "transform"
        }

    mutated_image = binary_path.read_bytes()
    changed_offsets = {
        offset
        for offset, (old_byte, new_byte) in enumerate(zip(original_image, mutated_image, strict=True))
        if old_byte != new_byte
    }
    expect(result["mutations_applied"] > 0 and mutated != original, f"result={result}")
    expect(
        bool(changed_offsets)
        and all(function_file_start <= offset < function_file_end for offset in changed_offsets)
        and all(text_file_start <= offset < text_file_end for offset in changed_offsets),
        f"ELF AArch64 DataFlowMutation wrote outside transform in .text: {sorted(changed_offsets)!r}",
    )
    expect(after == before, f"before={before}, after={after}")
    expect(
        [state[0] for state in after] == [value + 7 for value in _INPUTS for _nzcv in _NZCV_VALUES],
        f"unexpected AArch64 return values: {after!r}",
    )
    expect(rejected_after == rejected_code, "branching or memory-access functions must remain unchanged")


@pytest.mark.integration
def test_elf_arm64_data_flow_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target, original_bytes, address, _size, before = _copy_arm64_elf(tmp_path)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        mutation_pass = DataFlowMutationPass({"probability": 0.0, "seed": 20261206})
        result = mutation_pass.apply(binary)

    expect(result["mutations_applied"] == 0, f"probability=0 applied ELF AArch64 mutations: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained ELF AArch64 mutation records")
    expect(target.read_bytes() == original_bytes, "probability=0 changed the complete ELF AArch64 image")
    with Binary(target) as restored:
        restored.analyze("aa")
        function = _find_transform(restored)
        code = restored.read_bytes(int(function["addr"]), int(function["size"]))
    expect(_run_all_arm64_states(code, address) == before, "probability=0 changed ELF AArch64 observables")


@pytest.mark.integration
def test_elf_arm64_data_flow_partial_write_restores_full_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target, original_bytes, address, size, before = _copy_arm64_elf(tmp_path)
    partial_writes: list[tuple[int, bytes]] = []
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = _find_transform(binary)
        monkeypatch.setattr(binary, "get_functions", lambda: [function])
        real_write = binary.write_bytes

        def partial_write(write_address: int, data: bytes) -> bool:
            old = binary.read_bytes(write_address, len(data))
            if not partial_writes and data != old:
                first_changed = next(
                    index for index, pair in enumerate(zip(old, data, strict=True)) if pair[0] != pair[1]
                )
                prefix_length = first_changed + 1
                expect(prefix_length < len(data), "ELF AArch64 DFM instruction has no partial-write range")
                expect(
                    real_write(write_address, data[:prefix_length]), "could not inject partial ELF AArch64 DFM write"
                )
                partial_writes.append((write_address, bytes(data)))
                return False
            return real_write(write_address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        mutation_pass = DataFlowMutationPass({"probability": 1.0, "seed": 20261206})
        result = mutation_pass.apply(binary)

    expect(partial_writes, "ELF AArch64 DFM did not reach the injected partial write")
    expect(result["mutations_applied"] == 0, f"partial-write mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "partial-write rollback retained ELF AArch64 DFM records")
    expect(target.read_bytes() == original_bytes, "partial-write rollback changed the complete ELF AArch64 image")
    with Binary(target) as restored:
        restored.analyze("aa")
        function = _find_transform(restored)
        expect(
            int(function["addr"]) == address and int(function["size"]) == size, "rollback changed the target function"
        )
        code = restored.read_bytes(address, size)
    expect(_run_all_arm64_states(code, address) == before, "partial-write rollback changed ELF AArch64 observables")


@pytest.mark.integration
def test_elf_arm64_data_flow_validation_rejection_restores_full_image(tmp_path: Path) -> None:
    original_path = _build_arm64_elf(tmp_path)
    original_bytes = original_path.read_bytes()
    session = MorphSession(tmp_path / "elf-arm64-data-flow-validation-rejection")
    target = session.start(original_path)
    with Binary(target) as source:
        source.analyze("aaa")
        function = _find_transform(source)
        address, size = int(function["addr"]), int(function["size"])
        before = _run_all_arm64_states(source.read_bytes(address, size), address)

    validations: list[dict[str, Any]] = []
    mutation_pass = DataFlowMutationPass({"probability": 1.0, "seed": 20261206})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validations.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation_pass.apply(binary)

    expect(validations, "ELF AArch64 DFM did not reach validator rejection")
    expect(result["mutations_applied"] == 0, f"validator-rejected mutation was counted: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained ELF AArch64 DFM records")
    expect(target.read_bytes() == original_bytes, "validation rejection changed the complete ELF AArch64 image")
    with Binary(target) as restored:
        restored.analyze("aa")
        function = _find_transform(restored)
        code = restored.read_bytes(address, int(function["size"]))
    expect(_run_all_arm64_states(code, address) == before, "validation rejection changed ELF AArch64 observables")
    expect(session.cleanup(), "ELF AArch64 DFM validation-rejection session cleanup failed")


@pytest.mark.integration
def test_elf_arm64_data_flow_validator_exception_restores_full_image(tmp_path: Path) -> None:
    original_path = _build_arm64_elf(tmp_path)
    original_bytes = original_path.read_bytes()
    session = MorphSession(tmp_path / "elf-arm64-data-flow-validator-exception")
    target = session.start(original_path)
    with Binary(target) as source:
        source.analyze("aaa")
        function = _find_transform(source)
        address, size = int(function["addr"]), int(function["size"])
        before = _run_all_arm64_states(source.read_bytes(address, size), address)

    mutation_pass = DataFlowMutationPass({"probability": 1.0, "seed": 20261206})

    def raise_validation_error(_binary: Any, _record: dict[str, Any]) -> Any:
        raise ValueError("injected ELF AArch64 validator exception")

    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=raise_validation_error,
        ),
        session=session,
        checkpoint_per_mutation=True,
    )
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        with pytest.raises(RuntimeError, match="data-flow mutation validation failed") as error:
            mutation_pass.apply(binary)

    expect(isinstance(error.value.__cause__, ValueError), "validator exception cause was not preserved")
    expect(not mutation_pass.get_records(), "validator exception retained ELF AArch64 mutation records")
    expect(target.read_bytes() == original_bytes, "validator exception changed the complete ELF AArch64 image")
    with Binary(target) as restored:
        restored.analyze("aa")
        function = _find_transform(restored)
        code = restored.read_bytes(address, int(function["size"]))
    expect(_run_all_arm64_states(code, address) == before, "validator exception changed ELF AArch64 observables")
    expect(session.cleanup(), "ELF AArch64 DFM validator-exception session cleanup failed")


def test_arm64_elf_and_pe_targets_are_supported_but_other_formats_are_rejected() -> None:
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "ELF64") is None)
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "PE32+") is None)
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "PE64") == "unsupported format")
    expect(DataFlowMutationPass._unsupported_target_reason("arm64", "RAW") == "unsupported format")
    expect(DataFlowMutationPass._has_unsupported_arm64_instruction({"disasm": "str x0, [sp]"}))
    expect(DataFlowMutationPass._has_unsupported_arm64_instruction({"disasm": "cbz x0, 0x1000"}))
