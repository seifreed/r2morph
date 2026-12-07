"""Synthetic Unicorn evidence for the bounded Mach-O ARM32/A32 preview."""

from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from r2morph.relocations.cave_injector import CodeCaveInjector
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "self_modifying_code_macho_arm32"
_FIXTURE_SHA256 = "45dd86b1c78e2f70a757ea351f2e2e26b39a22d71699ec9909b94f0937e631e6"
_RUNTIME_BASE = 0x1000
_IMAGE_MAP_SIZE = 0x3000
_STACK_BASE = 0x4000
_STACK_SIZE = 0x1000
_SENTINEL = 0x5000
_TARGET_FILE_OFFSET = 0x420
_TARGET_SIZE = 16
_EXPECTED = 42


def _run(*, image: bytes, entry_offset: int, imports: tuple[int, int]) -> dict[str, Any]:
    emulator: Any = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    emulator.mem_map(_RUNTIME_BASE, _IMAGE_MAP_SIZE, unicorn.UC_PROT_ALL)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    emulator.mem_map(_SENTINEL, 0x1000, unicorn.UC_PROT_ALL)
    emulator.mem_write(_RUNTIME_BASE, image[:_IMAGE_MAP_SIZE])
    stack_pointer = _STACK_BASE + _STACK_SIZE - 8
    emulator.mem_write(stack_pointer, struct.pack("<I", _SENTINEL))
    emulator.reg_write(UC_ARM_REG_SP, stack_pointer)
    emulator.reg_write(UC_ARM_REG_LR, _SENTINEL)
    tracked_registers = tuple(getattr(unicorn.arm_const, f"UC_ARM_REG_R{index}") for index in range(1, 13))
    for index, register in enumerate(tracked_registers, start=1):
        emulator.reg_write(register, 0x12000000 + index * 0x101)
    # Keep Unicorn's configured ARM mode; the fixture's leaf does not modify flags.
    initial_registers = {register: int(emulator.reg_read(register)) for register in tracked_registers}
    initial_cpsr = int(emulator.reg_read(UC_ARM_REG_CPSR))
    calls: list[tuple[int, int, int, int]] = []
    import_addresses = tuple(_RUNTIME_BASE + offset for offset in imports)

    def imported_function(uc: Any, address: int, _size: int, _data: Any) -> None:
        if address not in import_addresses:
            return
        r0 = int(uc.reg_read(UC_ARM_REG_R0))
        r1 = int(uc.reg_read(unicorn.arm_const.UC_ARM_REG_R1))
        r2 = int(uc.reg_read(unicorn.arm_const.UC_ARM_REG_R2))
        calls.append((address - _RUNTIME_BASE, r0, r1, r2))
        if address == import_addresses[0]:
            uc.mem_protect(r0, r1, r2)
        uc.reg_write(UC_ARM_REG_R0, 0)
        # Explicit loader/import hook: return directly to the stub's LR.
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    emulator.hook_add(unicorn.UC_HOOK_CODE, imported_function)
    try:
        emulator.emu_start(_RUNTIME_BASE + entry_offset, _SENTINEL, count=5000)
    except unicorn.unicorn_py3.unicorn.UcError as error:
        raise AssertionError(
            f"ARM32 preview fault at 0x{emulator.reg_read(UC_ARM_REG_PC):x}; calls={calls!r}"
        ) from error
    return {
        "r0": int(emulator.reg_read(UC_ARM_REG_R0)),
        "sp": int(emulator.reg_read(UC_ARM_REG_SP)),
        "pc": int(emulator.reg_read(UC_ARM_REG_PC)),
        "cpsr": int(emulator.reg_read(UC_ARM_REG_CPSR)),
        "registers": {register: int(emulator.reg_read(register)) for register in tracked_registers},
        "initial_registers": initial_registers,
        "initial_cpsr": initial_cpsr,
        "calls": calls,
        "target": bytes(emulator.mem_read(_RUNTIME_BASE + _TARGET_FILE_OFFSET, 16)),
        "initial_sp": stack_pointer,
    }


def _target_function(binary: Binary) -> dict[str, Any]:
    function = next((item for item in binary.get_functions() if item.get("name") == "sym._encrypted_target"), None)
    if function is None:
        raise AssertionError(f"encrypted target symbol was not analyzed: {binary.get_functions()!r}")
    return function


@pytest.mark.parametrize(
    ("section_address", "expected_bias"),
    ((0x420, 0x1000), (0x1420, 0), (0x2420, None)),
)
def test_macho_arm32_runtime_bias_resolves_both_radare2_address_domains(
    section_address: int, expected_bias: int | None
) -> None:
    class SectionBinary:
        @staticmethod
        def get_sections() -> list[dict[str, Any]]:
            return [
                {
                    "name": "0.__TEXT.__text",
                    "paddr": 0x420,
                    "vaddr": section_address,
                }
            ]

    expect(SelfModifyingCodePass._macho_arm32_address_bias(SectionBinary(), _RUNTIME_BASE) == expected_bias)


def test_macho_arm32_decrypt_stub_targets_same_runtime_va_for_rva_and_preferred_va() -> None:
    common = {
        "func_size": _TARGET_SIZE,
        "key_byte": 0x5A,
        "saved_prologue": bytes.fromhex("01020304"),
        "runtime_base": _RUNTIME_BASE,
        "mprotect_stub_addr": _RUNTIME_BASE + 0xC00,
        "icache_stub_addr": _RUNTIME_BASE + 0xC0C,
    }
    relative = SelfModifyingCodePass._build_xor_decrypt_stub_macho_arm32(
        cave_addr=0x800,
        func_addr=_TARGET_FILE_OFFSET,
        runtime_address_bias=_RUNTIME_BASE,
        **common,
    )
    preferred = SelfModifyingCodePass._build_xor_decrypt_stub_macho_arm32(
        cave_addr=0x1800,
        func_addr=_RUNTIME_BASE + _TARGET_FILE_OFFSET,
        runtime_address_bias=0,
        **common,
    )
    expect(relative is not None and preferred is not None and relative == preferred)


@pytest.mark.integration
def test_synthetic_macho_arm32_preview_decrypts_leaf_with_explicit_import_hooks(tmp_path: Path) -> None:
    pytest.importorskip("unicorn")
    original_image = _FIXTURE.read_bytes()
    expect(hashlib.sha256(original_image).hexdigest() == _FIXTURE_SHA256, "fixture changed")
    image_path = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, image_path)

    with Binary(image_path, writable=True) as binary:
        binary.analyze("aaa")
        imports = SelfModifyingCodePass._macho_arm32_runtime_info(binary)
        expect(imports == (_RUNTIME_BASE, 0xC00, 0xC0C), f"unexpected synthetic import table: {imports!r}")
        expect(
            {entry["name"] for entry in binary.r2.cmdj("iij")} == {"mprotect", "sys_icache_invalidate"},
            "loader metadata did not expose both synthetic imports",
        )
        target = _target_function(binary)
        expect(target.get("size") == _TARGET_SIZE, f"unexpected encrypted target analysis: {target!r}")
        target_address = int(target["addr"])
        address_bias = SelfModifyingCodePass._macho_arm32_address_bias(binary, _RUNTIME_BASE)
        expect(address_bias is not None, "radare2 target address domain was not proven")
        expect(
            target_address + (address_bias or 0) == _RUNTIME_BASE + _TARGET_FILE_OFFSET,
            f"unexpected target runtime address: {target_address:#x} + {address_bias!r}",
        )
        original_target = binary.read_bytes(target_address, target["size"])
        baseline = _run(image=original_image, entry_offset=_TARGET_FILE_OFFSET, imports=(0xC00, 0xC0C))

        mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        result = mutation.apply(binary)
        records = [record for record in mutation.get_records() if record.function_address == target_address]
        expect(result["functions_encrypted"] == 1, f"no ARM32 mutation applied: {result!r}")
        expect(len(records) == 1, "the A32 target did not produce exactly one mutation record")
        if not records:
            raise AssertionError("the A32 target did not produce exactly one mutation record")
        record = records[0]
        mutated_image = image_path.read_bytes()
        mutated_target = binary.read_bytes(target_address, target["size"])
        cave = record.metadata["cave_address"]
        stub = binary.read_bytes(cave, record.metadata["stub_size"])

    protected = _run(image=mutated_image, entry_offset=_TARGET_FILE_OFFSET, imports=(0xC00, 0xC0C))
    expect(baseline["r0"] == protected["r0"] == _EXPECTED, "target return value changed")
    expect(baseline["sp"] == protected["sp"] == baseline["initial_sp"], "stack pointer changed")
    expect(protected["pc"] == _SENTINEL, f"the target returned to the wrong address: 0x{protected['pc']:x}")
    expect(protected["registers"] == baseline["registers"] == baseline["initial_registers"], "GPR state changed")
    expect(protected["cpsr"] == baseline["cpsr"] == baseline["initial_cpsr"], "condition flags changed")
    expect(baseline["target"] == original_target, "fixture target bytes differ")
    expect(protected["target"] == original_target, "runtime decrypt did not restore the leaf bytes")
    expect(
        [call[0] for call in protected["calls"]] == [0xC00, 0xC00, 0xC0C],
        f"unexpected modeled import call sequence: {protected['calls']!r}",
    )
    expect(protected["calls"][0][1:] == (0x1000, 0x1000, 7), "RWX mprotect arguments differ")
    expect(protected["calls"][1][1:] == (0x1000, 0x1000, 5), "RX mprotect arguments differ")
    expect(
        protected["calls"][2][1:3] == (0x1420, 16),
        f"cache invalidation arguments differ: {protected['calls'][2]!r}",
    )
    expect(len(stub) > 0 and mutated_target != original_target, "mutation output was not installed")


@pytest.mark.integration
def test_synthetic_macho_arm32_install_failure_restores_entire_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    image_path = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, image_path)
    original_image = image_path.read_bytes()
    mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(image_path, writable=True) as binary:
        binary.analyze("aaa")
        original_write = binary.write_bytes
        target_address = int(_target_function(binary)["addr"])
        fail_once = True

        def fail_encrypted_body(address: int, data: bytes) -> bool:
            nonlocal fail_once
            if address == target_address + 4 and fail_once:
                fail_once = False
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_encrypted_body)
        result = mutation.apply(binary)
        expect(result["functions_encrypted"] == 0, "failed install reported a mutation")
        expect(not mutation.get_records(), "failed install emitted a mutation record")

    expect(not fail_once, "injected encrypted-body write failure was not reached")
    expect(image_path.read_bytes() == original_image, "failed installation did not restore the entire file")


@pytest.mark.parametrize(
    "rejection",
    ("pie", "missing_mprotect", "bad_indirect", "non_rx_text", "non_writable_maxprot", "bad_text_bounds", "no_dylib"),
)
def test_synthetic_macho_arm32_rejects_unproven_loader_or_file_contract(tmp_path: Path, rejection: str) -> None:
    image = bytearray(_FIXTURE.read_bytes())
    if rejection == "pie":
        struct.pack_into("<I", image, 24, 0x200000)
    elif rejection == "missing_mprotect":
        image = bytearray(image.replace(b"_mprotect", b"_xprotect", 1))
    elif rejection == "bad_indirect":
        struct.pack_into("<I", image, 0x2060, 0xFFFFFFFF)
    elif rejection == "non_rx_text":
        struct.pack_into("<I", image, 72, 7)
    elif rejection == "non_writable_maxprot":
        struct.pack_into("<I", image, 68, 5)
    elif rejection == "bad_text_bounds":
        struct.pack_into("<I", image, 28 + 56 + 36, 0x1000)
    else:
        struct.pack_into("<I", image, 28 + 192 + 124, 0x18)
    path = tmp_path / f"{_FIXTURE.name}_{rejection}"
    path.write_bytes(image)
    before = path.read_bytes()
    mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        expect(SelfModifyingCodePass._macho_arm32_runtime_info(binary) is None, "invalid import contract accepted")
        result = mutation.apply(binary)
        expect(result["functions_encrypted"] == 0, "invalid image was transformed")

    expect(path.read_bytes() == before, "rejected image bytes changed")


def test_synthetic_macho_arm32_rejects_incoming_xrefs_to_cave(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, path)
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        target_address = int(_target_function(binary)["addr"])
        caves = CodeCaveInjector(binary).find_executable_caves(min_size=196)
        expect(bool(caves), "fixture has no executable cave")
        if not caves:
            raise AssertionError("fixture has no executable cave")
        candidate = caves[0]
        original_cmdj = binary.r2.cmdj

        def xref_into_candidate(command: str) -> Any:
            if command == "axlj":
                return [{"to": candidate.address}]
            return original_cmdj(command)

        monkeypatch.setattr(binary.r2, "cmdj", xref_into_candidate)
        selected = SelfModifyingCodePass._find_macho_arm32_cave(CodeCaveInjector(binary), binary, target_address, 196)
        expect(selected is None, "a cave with an incoming reference was selected")
