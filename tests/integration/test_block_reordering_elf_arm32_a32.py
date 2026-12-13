from __future__ import annotations

import shutil
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_ALL, Uc, arm_const

from r2morph.core.binary import Binary
from r2morph.mutations.block_reordering import BlockReorderingPass, _elf_arm32_text_range_if_safe
from r2morph.session import MorphSession
from tests.utils.assertions import expect

_FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures"
_FIXTURE = _FIXTURE_DIR / "block_reordering_elf_arm32_a32"
_SOURCE = _FIXTURE_DIR / "block_reordering_elf_arm32_a32.s"
_CODE = 0x1000
_STOP = 0x4000
_PAGE = 0x1000
_SIZE = 40
_PT_GNU_STACK = 0x6474E551
_PT_ARM_EXIDX = 0x70000001


def _run_function(code: bytes, value: int, flags: int) -> tuple[Any, ...]:
    emulator = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    emulator.mem_map(_CODE, 3 * _PAGE, UC_PROT_ALL)
    emulator.mem_write(_CODE, code)
    emulator.mem_write(_CODE + _PAGE, bytes((i * 13 + 5) & 0xFF for i in range(_PAGE)))
    for index in range(13):
        emulator.reg_write(getattr(arm_const, f"UC_ARM_REG_R{index}"), 0x1000 + index * 0x111)
    emulator.reg_write(arm_const.UC_ARM_REG_R0, value)
    emulator.reg_write(arm_const.UC_ARM_REG_CPSR, 0x13 | flags)
    emulator.reg_write(arm_const.UC_ARM_REG_SP, _CODE + 3 * _PAGE - 16)
    emulator.reg_write(arm_const.UC_ARM_REG_LR, _STOP)
    emulator.emu_start(_CODE, _STOP, count=128)
    state = (
        tuple(emulator.reg_read(getattr(arm_const, f"UC_ARM_REG_R{index}")) for index in range(13)),
        emulator.reg_read(arm_const.UC_ARM_REG_SP),
        emulator.reg_read(arm_const.UC_ARM_REG_LR),
        emulator.reg_read(arm_const.UC_ARM_REG_PC),
        emulator.reg_read(arm_const.UC_ARM_REG_CPSR),
        bytes(emulator.mem_read(_CODE + _PAGE, _PAGE)),
    )
    emulator.emu_stop()
    return state


def _open_and_analyze(binary: Binary) -> None:
    binary.analyze("aaa")
    functions = binary.get_functions()
    function = next(item for item in functions if int(item["addr"]) == _CODE)
    binary.r2.cmd(f"af @ 0x{_CODE:x}")
    binary._functions_cache = [function]


@pytest.mark.integration
def test_elf_arm32_a32_reordering_preserves_full_emulated_state(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _open_and_analyze(binary)
        expect(
            binary.get_arch_info()
            == {"arch": "arm", "bits": 32, "endian": "little", "format": "ELF32", "machine": "ARM"}
        )
        expect(_elf_arm32_text_range_if_safe(binary) == (_CODE, _SIZE))
        original = binary.read_bytes(_CODE, _SIZE)
        before_states = [
            _run_function(original, value, flags)
            for value in (0, 1, 2, 0xFFFFFFFF, 0x100)
            for flags in (0, 0x20000000, 0x40000000, 0x80000000, 0xA0000000)
        ]
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        mutated = binary.read_bytes(_CODE, _SIZE)
        after_states = [
            _run_function(mutated, value, flags)
            for value in (0, 1, 2, 0xFFFFFFFF, 0x100)
            for flags in (0, 0x20000000, 0x40000000, 0x80000000, 0xA0000000)
        ]
        expect(mutation_pass.get_support().supports("ELF", "arm"))
        expect(result["mutations_applied"] == 1 and mutated != original, result)
        expect(before_states == after_states, "ELF ARM32/A32 reordering changed machine state or memory")
        expect([state[0][0] for state in after_states[::5]] == [0, 1, 2, 2, 2])
        binary.save()
    changed = {
        index
        for index, (before, after) in enumerate(zip(original_file, target.read_bytes(), strict=True))
        if before != after
    }
    expect(changed and changed <= set(range(_CODE, _CODE + _SIZE)), changed)


@pytest.mark.integration
def test_elf_arm32_a32_probability_zero_is_full_image_noop(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()
    original_code = original_file[_CODE : _CODE + _SIZE]
    reference_states = [
        _run_function(original_code, value, flags)
        for value in (0, 1, 2, 0xFFFFFFFF, 0x100)
        for flags in (0, 0x20000000, 0x40000000, 0x80000000, 0xA0000000)
    ]
    with Binary(target, writable=True) as binary:
        _open_and_analyze(binary)
        mutation_pass = BlockReorderingPass({"probability": 0.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        binary.save()

    expect(result["mutations_applied"] == 0, f"probability=0 applied a reorder: {result!r}")
    expect(not mutation_pass.get_records(), "probability=0 retained block-reordering records")
    expect(target.read_bytes() == original_file, "probability=0 changed the complete ELF ARM32 image")
    after_code = target.read_bytes()[_CODE : _CODE + _SIZE]
    after_states = [
        _run_function(after_code, value, flags)
        for value in (0, 1, 2, 0xFFFFFFFF, 0x100)
        for flags in (0, 0x20000000, 0x40000000, 0x80000000, 0xA0000000)
    ]
    expect(reference_states == after_states, "probability=0 changed emulated A32 behavior")


@pytest.mark.integration
@pytest.mark.parametrize("unsafe_kind", ("relocatable", "dynamic_segment", "unwind_segment", "bad_alignment"))
def test_elf_arm32_a32_unsafe_image_contract_is_rejected_without_writes(unsafe_kind: str, tmp_path: Path) -> None:
    image = bytearray(_FIXTURE.read_bytes())
    if unsafe_kind == "relocatable":
        struct.pack_into("<H", image, 16, 1)  # ET_REL
    else:
        program_offset = struct.unpack_from("<I", image, 28)[0]
        program_size, program_count = struct.unpack_from("<HH", image, 42)
        headers = [program_offset + index * program_size for index in range(program_count)]
        if unsafe_kind == "dynamic_segment":
            header = next(item for item in headers if struct.unpack_from("<I", image, item)[0] == _PT_GNU_STACK)
            struct.pack_into("<I", image, header, 2)  # PT_DYNAMIC
        elif unsafe_kind == "unwind_segment":
            header = next(item for item in headers if struct.unpack_from("<I", image, item)[0] == _PT_GNU_STACK)
            struct.pack_into("<I", image, header, _PT_ARM_EXIDX)
        else:
            header = next(item for item in headers if struct.unpack_from("<I", image, item)[0] == 1)
            struct.pack_into("<I", image, header + 28, 3)  # non power-of-two p_align
    target = tmp_path / _FIXTURE.name
    target.write_bytes(image)
    with Binary(target, writable=True) as binary:
        _open_and_analyze(binary)
        expect(_elf_arm32_text_range_if_safe(binary) is None)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        expect(result["mutations_applied"] == 0, result)
        binary.save()
    expect(target.read_bytes() == image, "unsafe ELF32 image was modified")


@pytest.mark.integration
def test_elf_arm32_a32_partial_write_failure_restores_original_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()
    with Binary(target, writable=True) as binary:
        _open_and_analyze(binary)
        original = binary.read_bytes(_CODE, _SIZE)
        real_write = binary.write_bytes
        failed_once = False

        def partial_write(address: int, data: bytes) -> bool:
            nonlocal failed_once
            if address == _CODE and data != original and not failed_once:
                failed_once = True
                expect(real_write(address, data[:16]))
                return False
            return real_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", partial_write)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        expect(failed_once)
        expect(result["mutations_applied"] == 0, result)
        expect(binary.read_bytes(_CODE, _SIZE) == original)
    expect(target.read_bytes() == original_file)


@pytest.mark.integration
def test_elf_arm32_a32_validation_rejection_rolls_back_full_image(tmp_path: Path) -> None:
    session = MorphSession(tmp_path / "elf-arm32-block-reordering-validation-rollback")
    target = session.start(_FIXTURE)
    original_file = target.read_bytes()
    original_code = original_file[_CODE : _CODE + _SIZE]
    validation_calls: list[dict[str, Any]] = []
    mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
    mutation_pass.bind_runtime(
        validation_manager=SimpleNamespace(
            capture_structural_baseline=lambda *_args: {},
            validate_mutation=lambda _binary, record: validation_calls.append(record) or SimpleNamespace(passed=False),
        ),
        session=session,
        checkpoint_per_mutation=True,
    )

    with Binary(target, writable=True) as binary:
        _open_and_analyze(binary)
        result = mutation_pass.apply(binary)
        binary.save()

    expect(validation_calls, "ELF ARM32/A32 block reordering did not reach mutation validation")
    expect(result["mutations_applied"] == 0, f"rejected reorder was counted as applied: {result!r}")
    expect(not mutation_pass.get_records(), "validation rejection retained block-reordering records")
    expect(target.read_bytes() == original_file, "validation rejection changed the complete ELF ARM32 image")
    expect(
        _run_function(target.read_bytes()[_CODE : _CODE + _SIZE], 1, 0xA0000000)
        == _run_function(original_code, 1, 0xA0000000),
        "validation rejection changed emulated A32 state",
    )
    expect(session.cleanup(), "ELF ARM32 BlockReordering validation session cleanup failed")
