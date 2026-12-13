from __future__ import annotations

import hashlib
import platform
import shutil
from pathlib import Path
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.block_reordering import (
    BlockReorderingPass,
    _macho_arm64_has_relocations,
    _macho_arm64_has_unwind_sections,
)
from tests.utils.assertions import expect
from tests.utils.process import run_command

_FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures"
_POSITIVE = _FIXTURE_DIR / "block_reordering_macho_aarch64.o"
_POSITIVE_SHA256 = "3bc373d2cd30ef55dca4fa022621e9e7feba6fde336e6098cbb237e9eee1d981"
_NEGATIVES = {
    "external_xref": "aba645f73e5ed7f5a6f346fd6e1e525372c873f1b8ef88e372dc13e2b40dbaf7",
    "relocation": "546bba1607c149183df4b6abebfa3ea217c025e71db0c013f99ec7cc674c1b8c",
    "unwind": "8d49647b1b4f282f8792579e9fe125f44513947593597d1a5b81dd7c200c3fc5",
    "unsupported": "7f1faf45432eba484a73a2807744e5b257ee98c5b3ff89d30239acedbcfeee39",
}
_CODE_BASE = 0x100000
_PAGE_SIZE = 0x1000
_TEXT_SIZE = 32
_FUNCTION = {"addr": 0, "size": _TEXT_SIZE, "name": "_reorder_leaf"}
_INPUTS = (0, 1, 0x7FFFFFFF, 0xFFFFFFFF)


class _PartialWriteThenFail:
    """Leave a torn function write before rejecting the first write call."""

    def __init__(self, binary: Binary) -> None:
        self._binary = binary
        self._write_count = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._binary, name)

    def write_bytes(self, address: int, data: bytes) -> bool:
        self._write_count += 1
        if self._write_count == 1:
            self._binary.write_bytes(address, data[:8])
            return False
        return self._binary.write_bytes(address, data)


def _run_native_macho_driver(object_path: Path, tmp_path: Path, name: str) -> int:
    clang = shutil.which("clang")
    if clang is None:
        pytest.skip("clang is required for native Mach-O ARM64 block-reordering evidence")
    source = tmp_path / f"{name}.c"
    executable = tmp_path / name
    source.write_text(
        "#include <stdint.h>\n"
        "extern uint32_t reorder_leaf(uint32_t);\n"
        "int main(void) {\n"
        "  const uint32_t inputs[] = {0, 1, 0x7fffffff, 0xffffffff};\n"
        "  const uint32_t outputs[] = {0x22, 0x12, 0x80000010, 0x10};\n"
        "  for (unsigned i = 0; i < 4; ++i) {\n"
        "    if (reorder_leaf(inputs[i]) != outputs[i]) return (int)i + 1;\n"
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="ascii",
    )
    run_command(
        [clang, "-arch", "arm64", str(source), str(object_path), "-o", str(executable)],
        check=True,
        text=True,
        timeout=30,
    )
    result = run_command([str(executable)], check=False, text=True, timeout=30)
    return int(result.returncode)


def _run_arm64_function(code: bytes, value: int, nzcv: int) -> tuple[object, ...]:
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE_BASE, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    data_start = _CODE_BASE + _PAGE_SIZE
    memory = bytes((index * 17 + 3) & 0xFF for index in range(3 * _PAGE_SIZE))
    emulator.mem_write(data_start, memory)
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x1000 + index * 0x101)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _CODE_BASE + 3 * _PAGE_SIZE)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, data_start + 3 * _PAGE_SIZE)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, nzcv)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0x01000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0x00000008)
    for index in range(32):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), (1 << (index % 127)) | index)

    emulator.emu_start(_CODE_BASE, _CODE_BASE + 3 * _PAGE_SIZE, count=256)
    registers = tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31))
    vectors = tuple(emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{index}")) for index in range(32))
    state = (
        registers,
        emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
        emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
        emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPCR),
        emulator.reg_read(arm64_const.UC_ARM64_REG_FPSR),
        vectors,
        bytes(emulator.mem_read(data_start, 3 * _PAGE_SIZE)),
    )
    emulator.emu_stop()
    return state


def _prime_object_analysis(binary: Binary, *, include_external_refs: bool = True) -> None:
    """Select the fixture's exported symbol as the function under test.

    Radare2 does not create `aflj` entries for this relocatable object, so the
    test supplies the already symbol-identified candidate to the pass cache.
    Basic-block and xref discovery remain backed by radare2.
    """
    binary.analyze("aaa")
    binary.r2.cmd("af @ 0")
    if not include_external_refs:
        binary.r2.cmd("axd 0x10 0x20")
    binary._functions_cache = [_FUNCTION.copy()]


@pytest.mark.integration
def test_macho_aarch64_block_reordering_mutates_real_function_and_preserves_full_state(tmp_path: Path) -> None:
    target = tmp_path / _POSITIVE.name
    shutil.copyfile(_POSITIVE, target)
    original_file = target.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _POSITIVE_SHA256)

    with Binary(target, writable=True) as binary:
        _prime_object_analysis(binary)
        architecture = binary.get_arch_info()
        sections = binary.get_sections()
        text = next(section for section in sections if section.get("name", "").endswith("__text"))
        address = int(_FUNCTION["addr"])
        original = binary.read_bytes(address, _TEXT_SIZE)
        before_states = [
            _run_arm64_function(original, value, nzcv) for value in _INPUTS for nzcv in (0x00000000, 0xF0000000)
        ]
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        mutated = binary.read_bytes(address, _TEXT_SIZE)
        after_states = [
            _run_arm64_function(mutated, value, nzcv) for value in _INPUTS for nzcv in (0x00000000, 0xF0000000)
        ]
        support = mutation_pass.get_support()
        updated_file = target.read_bytes()

    expect(architecture == {"arch": "arm", "bits": 64, "endian": "little", "format": "MACH064", "machine": "all"})
    expect(support.supports("Mach-O", "arm64"), support)
    expect(result["mutations_applied"] == 1 and mutated != original, result)
    expect(before_states == after_states, "Mach-O ARM64 reordering changed machine state or data memory")
    expect([state[0][0] for state in after_states[::2]] == [0x22, 0x12, 0x80000010, 0x10])
    text_offset = int(text["paddr"])
    changed_offsets = {
        index for index, (before, after) in enumerate(zip(original_file, updated_file, strict=True)) if before != after
    }
    expect(changed_offsets and changed_offsets <= set(range(text_offset, text_offset + _TEXT_SIZE)), changed_offsets)
    expect(len(updated_file) == len(original_file), "Mach-O object size changed")


@pytest.mark.integration
def test_macho_aarch64_block_reordering_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _POSITIVE.name
    shutil.copyfile(_POSITIVE, target)
    original = target.read_bytes()
    mutation_pass = BlockReorderingPass({"probability": 0.0, "max_functions": 1, "seed": 1})

    with Binary(target, writable=True) as binary:
        _prime_object_analysis(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "probability=0 retained block-reordering records")
    expect(target.read_bytes() == original, "probability=0 changed the Mach-O ARM64 object")


@pytest.mark.integration
def test_macho_aarch64_block_reordering_restores_partial_write_failure(tmp_path: Path) -> None:
    target = tmp_path / _POSITIVE.name
    shutil.copyfile(_POSITIVE, target)
    original_file = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _prime_object_analysis(binary)
        original_function = binary.read_bytes(_FUNCTION["addr"], _TEXT_SIZE)
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(_PartialWriteThenFail(binary))
        restored_function = binary.read_bytes(_FUNCTION["addr"], _TEXT_SIZE)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(not mutation_pass.get_records(), "failed partial write retained block-reordering records")
    expect(target.read_bytes() == original_file, "failed partial write changed the Mach-O ARM64 object")
    expect(restored_function == original_function, "failed partial write did not restore the complete function")


@pytest.mark.integration
def test_macho_aarch64_block_reordering_preserves_native_linked_behavior(tmp_path: Path) -> None:
    if platform.system() != "Darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        pytest.skip("native Mach-O ARM64 block-reordering evidence requires Apple Silicon")
    original_object = tmp_path / "original.o"
    mutated_object = tmp_path / "mutated.o"
    shutil.copyfile(_POSITIVE, original_object)
    shutil.copyfile(_POSITIVE, mutated_object)

    original_status = _run_native_macho_driver(original_object, tmp_path, "original")
    with Binary(mutated_object, writable=True) as binary:
        _prime_object_analysis(binary)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        binary.save()
    mutated_status = _run_native_macho_driver(mutated_object, tmp_path, "mutated")

    expect(result["mutations_applied"] == 1, result)
    expect(original_status == mutated_status == 0, (original_status, mutated_status))


@pytest.mark.parametrize("case", tuple(_NEGATIVES))
@pytest.mark.integration
def test_macho_aarch64_unsafe_objects_are_rejected_byte_invariant(case: str, tmp_path: Path) -> None:
    fixture = _FIXTURE_DIR / f"block_reordering_macho_aarch64_{case}.o"
    original = fixture.read_bytes()
    expect(hashlib.sha256(original).hexdigest() == _NEGATIVES[case])
    target = tmp_path / fixture.name
    shutil.copyfile(fixture, target)

    with Binary(target, writable=True) as binary:
        _prime_object_analysis(binary)
        if case == "external_xref":
            expect(any(xref.get("from", -1) >= _TEXT_SIZE for xref in binary.r2.cmdj("axtj @ 0x10") or []))
        if case == "relocation":
            expect(_macho_arm64_has_relocations(binary) is True)
        if case == "unwind":
            expect(_macho_arm64_has_unwind_sections(binary) is True)

        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(target.read_bytes() == original, f"unsafe {case} input was modified")


@pytest.mark.integration
def test_macho_aarch64_rejects_non_object_header_without_writing(tmp_path: Path) -> None:
    target = tmp_path / _POSITIVE.name
    malformed = bytearray(_POSITIVE.read_bytes())
    malformed[12:16] = (2).to_bytes(4, "little")  # MH_EXECUTE is outside this object-only cell.
    target.write_bytes(malformed)
    before = target.read_bytes()

    with Binary(target, writable=True) as binary:
        _prime_object_analysis(binary)
        expect(_macho_arm64_has_relocations(binary) is None)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, result)
    expect(target.read_bytes() == before, "unsupported Mach-O file type was modified")
