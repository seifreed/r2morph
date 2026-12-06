"""Bounded PE ARM64 conditional-branch widening verified with Unicorn."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.short_jump_patching import ShortJumpPatchingPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "short_jump_patching_pe_arm64.exe"
_FIXTURE_SHA256 = "1d094b0f69fe4e52be56201d2da5f33aabd592644558aed40ec4358800660171"
_ARM64_BITS = 64
_PATCH_BYTES = 8
_BRANCH_COUNT = 4
_PAGE_SIZE = 0x1000


def _run(code: bytes, address: int, value: int) -> tuple[int, ...]:
    page = address & ~(_PAGE_SIZE - 1)
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    stop = page + 3 * _PAGE_SIZE
    for index in range(31):
        emulator.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0x101 + index)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0x90000000)
    emulator.emu_start(address, stop, count=128)
    expect(emulator.reg_read(arm64_const.UC_ARM64_REG_PC) == stop)
    return tuple(
        [emulator.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")) for index in range(31)]
        + [emulator.reg_read(arm64_const.UC_ARM64_REG_SP), emulator.reg_read(arm64_const.UC_ARM64_REG_NZCV)]
    )


@pytest.mark.integration
def test_pe_arm64_short_jump_patching_preserves_conditional_branch_semantics(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        entry = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        no_slack = next(function for function in binary.get_functions() if "no_slack" in function.get("name", ""))
        address = int(entry.get("addr", entry.get("offset", 0)))
        no_slack_address = int(no_slack.get("addr", no_slack.get("offset", 0)))
        original_code = binary.read_bytes(address, int(entry["size"]))
        branch_instructions = [
            instruction
            for instruction in binary.get_function_disasm(address)
            if instruction.get("opcode", "").split(maxsplit=1)[0] in {"cbz", "cbnz", "tbz", "tbnz"}
        ]
        no_slack_before = binary.read_bytes(no_slack_address, 8)
        before = [_run(original_code, address, value) for value in (0, 1, 8, 24)]

        mutation_pass = ShortJumpPatchingPass({"probability": 1.0, "seed": 1337})
        result = mutation_pass.apply(binary)
        mutated_code = binary.read_bytes(address, int(entry["size"]))
        no_slack_after = binary.read_bytes(no_slack_address, 8)
        after = [_run(mutated_code, address, value) for value in (0, 1, 8, 24)]
        text = next(section for section in binary.get_sections() if section.get("name") == ".text")
        support = mutation_pass.get_support()
        records = mutation_pass.get_records()

    mutated_file = target.read_bytes()
    text_start = int(text["paddr"])
    text_end = text_start + int(text["size"])
    changed_offsets = {
        index for index, (old, new) in enumerate(zip(original_file, mutated_file, strict=True)) if old != new
    }
    patched_addresses = {int(record.start_address) for record in records}
    expected_file_spans = {text_start + branch_address - int(text["vaddr"]) for branch_address in patched_addresses}
    checks = {
        "fixture digest": hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256,
        "PE32+ ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "declared PE ARM64 support": support.supports("PE", "arm64"),
        "fixture conditional branches require no relocations": len(branch_instructions) == _BRANCH_COUNT
        and all(instruction.get("reloc") is False for instruction in branch_instructions),
        "four bounded branch mutations": result["total_patched"] == _BRANCH_COUNT
        and len(records) == _BRANCH_COUNT
        and {record.original_disasm.split()[0] for record in records} == {"cbz", "cbnz", "tbz", "tbnz"},
        "replacement uses an inverted condition and wide B": all(
            len(bytes.fromhex(record.mutated_bytes)) == _PATCH_BYTES
            and int.from_bytes(bytes.fromhex(record.mutated_bytes)[:4], "little") & (1 << 24)
            != int.from_bytes(bytes.fromhex(record.original_bytes), "little") & (1 << 24)
            for record in records
        ),
        "all tested machine state is preserved": before == after and [state[0] for state in after] == [7, 13, 17, 19],
        "branch without adjacent NOP slack is rejected unchanged": no_slack_before == no_slack_after,
        "writes stay inside the four branch-plus-NOP spans": bool(changed_offsets)
        and all(
            any(start <= offset < start + _PATCH_BYTES for start in expected_file_spans) for offset in changed_offsets
        )
        and all(text_start <= offset < text_end for offset in changed_offsets),
        "PE layout preserved": len(original_file) == len(mutated_file)
        and original_file[:text_start] == mutated_file[:text_start],
    }
    expect(all(checks.values()), checks)
