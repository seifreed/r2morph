from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X30

from r2morph.core.binary import Binary
from r2morph.mutations.control_flow_flattening import ControlFlowFlatteningPass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_control_flow_flattening.exe"
_FIXTURE_SHA256 = "36e6070240173c586b2eea2fca1bb084de4ea79a5ebc023d70f21dd8545cae66"
_ARM64_BITS = 64
_PAGE_SIZE = 0x1000


def _run_arm64_function(code: bytes, address: int, value: int) -> int:
    page = address & ~(_PAGE_SIZE - 1)
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    stop = page + 3 * _PAGE_SIZE
    emulator.reg_write(UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE)
    emulator.reg_write(UC_ARM64_REG_X30, stop)
    emulator.reg_write(UC_ARM64_REG_X0, value)
    emulator.emu_start(address, stop, count=256)
    expect(emulator.reg_read(UC_ARM64_REG_PC) == stop)
    return emulator.reg_read(UC_ARM64_REG_X0)


@pytest.mark.integration
def test_pe_arm64_control_flow_flattening_preserves_function_semantics(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    original_file = target.read_bytes()

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function.get("addr", function.get("offset", 0)))
        size = int(function["size"])
        original_function = binary.read_bytes(address, size)
        before = [_run_arm64_function(original_function, address, value) for value in (0, 1)]

        mutation_pass = ControlFlowFlatteningPass(
            {"probability": 1.0, "opaque_predicate_density": 1, "max_functions_to_flatten": 1}
        )
        result = mutation_pass.apply(binary)
        mutated_function = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated_function, address, value) for value in (0, 1)]

        text = next(section for section in binary.get_sections() if section["name"] == ".text")
        support = mutation_pass.get_support()

    mutated_file = target.read_bytes()
    text_start = int(text["paddr"])
    text_end = text_start + int(text["size"])
    changed_offsets = [
        index for index, (old, new) in enumerate(zip(original_file, mutated_file, strict=True)) if old != new
    ]
    checks = {
        "fixture digest": hashlib.sha256(original_file).hexdigest() == _FIXTURE_SHA256,
        "PE32+ ARM64 target": architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS,
        "declared PE ARM64 support": support.supports("PE", "arm64"),
        "actual CFF mutation": result["jump_obfuscations"] == 1 and mutated_function != original_function,
        "changes confined to .text": bool(changed_offsets)
        and all(text_start <= offset < text_end for offset in changed_offsets),
        "image layout preserved": len(original_file) == len(mutated_file)
        and original_file[:text_start] == mutated_file[:text_start],
        "function behavior preserved": before == after == [0xFFFFFFFF, 2],
    }
    expect(all(checks.values()), checks)
