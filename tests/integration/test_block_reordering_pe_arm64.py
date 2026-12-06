from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, Uc, arm64_const

from r2morph.core.binary import Binary
from r2morph.mutations.block_reordering import BlockReorderingPass
from r2morph.platform.pe_handler import PEHandler
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "pe_arm64_control_flow_flattening.exe"
_FIXTURE_SHA256 = "36e6070240173c586b2eea2fca1bb084de4ea79a5ebc023d70f21dd8545cae66"
_PAGE_SIZE = 0x1000
_ARM64_BITS = 64
_INPUTS = (0, 1, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000)


def _run_arm64_function(code: bytes, address: int, value: int) -> tuple[object, ...]:
    page = address & ~(_PAGE_SIZE - 1)
    stop = page + 3 * _PAGE_SIZE
    emulator = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emulator.mem_map(page, 4 * _PAGE_SIZE, UC_PROT_ALL)
    emulator.mem_write(address, code)
    emulator.mem_write(page + 2 * _PAGE_SIZE, b"\xa5" * 64)
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, page + 2 * _PAGE_SIZE + 64)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, stop)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, value)
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0x50000000)
    emulator.emu_start(address, stop, count=256)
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
        bytes(emulator.mem_read(page + _PAGE_SIZE, 3 * _PAGE_SIZE)),
    )
    emulator.emu_stop()
    return state


@pytest.mark.integration
def test_pe_arm64_block_reordering_preserves_full_observables(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    fixture_bytes = target.read_bytes()
    expect(hashlib.sha256(fixture_bytes).hexdigest() == _FIXTURE_SHA256)

    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        architecture = binary.get_arch_info()
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function.get("addr", function.get("offset", 0)))
        size = int(function["size"])
        original_function = binary.read_bytes(address, size)
        before = [_run_arm64_function(original_function, address, value) for value in _INPUTS]
        mutation_pass = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1})
        result = mutation_pass.apply(binary)
        mutated_function = binary.read_bytes(address, size)
        after = [_run_arm64_function(mutated_function, address, value) for value in _INPUTS]
        support = mutation_pass.get_support()

    expect(
        architecture["format"] == "PE32+"
        and architecture["machine"] == "ARM64"
        and architecture["bits"] == _ARM64_BITS
        and support.supports("PE", "arm64"),
        architecture,
    )
    expect(result["mutations_applied"] == 1 and mutated_function != original_function, result)
    expect(before == after, "PE ARM64 block reordering changed machine state or memory observables")
    expect([state[0][0] for state in after] == [0xFFFFFFFF, 2, 0, 0x80000000, 0x80000001])

    handler = PEHandler(target)
    expect(handler.fix_checksum(), "failed to repair the PE checksum")
    expect(handler.validate_integrity()[0], "PE ARM64 integrity validation failed after block reordering")


@pytest.mark.integration
def test_pe_arm64_block_reordering_rejects_pc_relative_data_without_mutation(tmp_path: Path) -> None:
    target = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, target)
    with Binary(target, writable=True) as binary:
        binary.analyze("aaa")
        function = next(function for function in binary.get_functions() if function.get("name") == "entry0")
        address = int(function["addr"])
        size = int(function["size"])
        # ADRP is outside this cell's literal instruction subset.
        expect(binary.write_bytes(address + 8, bytes.fromhex("00000090")))
        binary.analyze("aaa")
        before = binary.read_bytes(address, size)
        result = BlockReorderingPass({"probability": 1.0, "max_functions": 1, "seed": 1}).apply(binary)
        after = binary.read_bytes(address, size)

    expect(result["mutations_applied"] == 0 and before == after, result)
