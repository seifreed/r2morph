"""Bounded emulated evidence for Mach-O AArch64 branch widening."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm64_short_jump_patching.o"
_SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "macho_arm64_short_jump_patching.s"
_FIXTURE_SHA256 = "71a42c9bbf55081cf4c75df7ecdc5ac24af021dcfe8a62616f71f07ba3314a61"
_SOURCE_SHA256 = "99aeb4c7ed6987378d5e10c78d3b02703b8aac6c326b943eb8562bdf6c1a45e2"
_ARM64_BITS = 64
_ARM64_INSTRUCTION_BYTES = 4
_CODE_BASE = 0x100000
_STACK_BASE = 0x400000
_PATCH_BYTES = 8
_BRANCH_COUNT = 4
_FUNCTION_COUNT = 2
_ENTRY_FUNCTION_SIZE = 72
_INITIAL_NZCV = 0x90000000


def _run(code: bytes, address: int, inputs: tuple[int, int, int, int]) -> tuple[int, ...]:
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(_CODE_BASE, 0x2000, UC_PROT_ALL)
    emulator.mem_write(_CODE_BASE, code)
    emulator.mem_map(_STACK_BASE, 0x1000, UC_PROT_ALL)
    stop = _CODE_BASE + 0x1FFC
    initial_stack = bytes(range(64))
    stack_start = _STACK_BASE + 0x700
    emulator.mem_write(stack_start, initial_stack)
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x100 + index)
    for index, value in enumerate(inputs):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, _STACK_BASE + 0x800)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, _INITIAL_NZCV)
    emulator.emu_start(_CODE_BASE + address, stop, count=128)
    expect(emulator.reg_read(arm64_const.UC_ARM64_REG_PC) == stop)
    return tuple(
        [emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)]
        + [
            emulator.reg_read(arm64_const.UC_ARM64_REG_SP),
            emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV),
            emulator.reg_read(arm64_const.UC_ARM64_REG_PC),
            int.from_bytes(emulator.mem_read(stack_start, len(initial_stack)), "little"),
        ]
    )


@pytest.mark.integration
def test_macho_arm64_short_jump_patching_preserves_emulated_observables(tmp_path: Path) -> None:
    original_file = _FIXTURE.read_bytes()
    source = _SOURCE.read_bytes()
    expect(hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256, "Mach-O object fixture digest changed")
    expect(hashlib.sha256(source).hexdigest() == _SOURCE_SHA256, "Mach-O assembly fixture digest changed")
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        text = next(section for section in binary.get_sections() if str(section.get("name", "")).endswith("__text"))
        text_start = int(text["vaddr"])
        text_bytes = binary.read_bytes(text_start, int(text["size"]))
        binary.r2.cmd(f"af @ 0x{text_start:x}")
        no_slack_address = text_start + 72
        binary.r2.cmd(f"af @ 0x{no_slack_address:x}")
        binary._functions_cache = None
        no_slack_before = binary.read_bytes(no_slack_address, 8)
        functions = binary.get_functions()
        entry = next(function for function in functions if int(function["addr"]) == text_start)
        branches = binary.r2.cmdj(f"pdj {_ENTRY_FUNCTION_SIZE} @ 0x{text_start:x}") or []
        branch_instructions = [
            instruction
            for instruction in branches
            if text_start <= int(instruction.get("addr", -1)) < text_start + int(entry["size"])
            and (instruction.get("mnemonic") or instruction.get("opcode", "").split(maxsplit=1)[0])
            in {"cbz", "cbnz", "tbz", "tbnz"}
        ]
        inputs = ((0, 0, 0, 0), (1, 1, 0, 0), (1, 0, 0, 0), (1, 0, 1, 2), (1, 0, 1, 0))
        before = [_run(text_bytes, 0, values) for values in inputs]

        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        records = [record.to_dict() for record in mutation_pass.get_records()]
        mutated_text = binary.read_bytes(text_start, int(text["size"]))
        no_slack_after = binary.read_bytes(no_slack_address, 8)
        after = [_run(mutated_text, 0, values) for values in inputs]
        architecture = binary.get_arch_info()
        support = mutation_pass.get_support()
        binary.save()

    mutated_file = target.read_bytes()
    text_file_start = int(text["paddr"])
    changed_offsets = {
        offset for offset, (old, new) in enumerate(zip(original_file, mutated_file, strict=True)) if old != new
    }
    allowed_spans = {
        text_file_start + int(record["start_address"]) - text_start + offset
        for record in records
        for offset in range(_PATCH_BYTES)
    }
    expected_outputs = (10, 20, 30, 40, 42)
    branch_mnemonics = {
        (instruction.get("mnemonic") or instruction.get("opcode", "").split(maxsplit=1)[0])
        for instruction in branch_instructions
    }
    checks = {
        "Mach-O ARM64 fixture": architecture["format"] == "MACH064"
        and architecture["bits"] == _ARM64_BITS
        and architecture["endian"] == "little",
        "target declaration is limited to the bounded Mach-O ARM64 cell": support.supports("Mach-O", "arm64"),
        "four conditional branch instructions discovered": len(branch_instructions) == _BRANCH_COUNT
        and branch_mnemonics == {"cbz", "cbnz", "tbz", "tbnz"},
        "branches have fixed-width instructions and explicit no-relocation evidence": all(
            instruction.get("size") == _ARM64_INSTRUCTION_BYTES and instruction.get("reloc") is False
            for instruction in branch_instructions
        ),
        "four branches patched into fixed eight-byte spans": result["total_patched"] == _BRANCH_COUNT
        and {record["metadata"]["original_mnemonic"] for record in records} == branch_mnemonics
        and all(len(bytes.fromhex(record["original_bytes"])) == _PATCH_BYTES for record in records),
        "taken and fall-through results and complete machine state match": before == after
        and tuple(state[0] for state in after) == expected_outputs,
        "branch without adjacent NOP slack is rejected byte-invariant": no_slack_before == no_slack_after,
        "only branch-plus-NOP spans changed": bool(changed_offsets) and changed_offsets <= allowed_spans,
        "file layout preserved": len(original_file) == len(mutated_file),
        "fixture contains the independently discovered entry functions": len(functions) == _FUNCTION_COUNT
        and entry["size"] == _ENTRY_FUNCTION_SIZE,
    }
    expect(all(checks.values()), {"checks": checks, "result": result, "records": records})
