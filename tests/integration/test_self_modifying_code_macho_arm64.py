"""Synthetic, loader-contract-bound ARM64 Mach-O SMC evidence."""

from __future__ import annotations

import hashlib
import shutil
import struct
from pathlib import Path
from typing import Any

import pytest
import unicorn
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, arm64_const
from unicorn.unicorn_py3.unicorn import UcError

from r2morph.core.binary import Binary
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from tests.utils.assertions import expect

_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "self_modifying_code_macho_arm64"
_FIXTURE_SHA256 = "db20eb1438dac1ca313a7a95136fa091709fc016a6c5d534635cce72685a9c78"
_RUNTIME_BASE = 0x100000000
_TARGET_RVA = 0x4EC
_SLID_RUNTIME_BASE = 0x200000000
_IMAGE_SIZE = 0x4000
_STACK_BASE = 0x20000000
_STACK_SIZE = 0x10000
_SENTINEL = 0x30000000
_PAGE_SIZE = 0x4000
_MACHO_LC_SEGMENT_64 = 0x19
_MACHO_LOAD_COMMAND_HEADER_SIZE = 8
_RESULT = 42
_GENERAL_REGISTERS = tuple(getattr(arm64_const, f"UC_ARM64_REG_X{index}") for index in range(31))
_VECTOR_REGISTERS = tuple(getattr(arm64_const, f"UC_ARM64_REG_Q{index}") for index in range(32))
_SPECIAL_REGISTERS = (
    arm64_const.UC_ARM64_REG_SP,
    arm64_const.UC_ARM64_REG_NZCV,
    arm64_const.UC_ARM64_REG_FPCR,
    arm64_const.UC_ARM64_REG_FPSR,
)


def _macho_address_to_rva(address: int, preferred_base: int) -> int:
    """Normalize radare2's RVA or preferred-VA address to an image-relative offset."""
    return address - preferred_base if address >= preferred_base else address


@pytest.mark.parametrize("address", (_TARGET_RVA, _RUNTIME_BASE + _TARGET_RVA))
def test_macho_arm64_rva_normalization_accepts_relative_and_preferred_addresses(address: int) -> None:
    expect(_macho_address_to_rva(address, _RUNTIME_BASE) == _TARGET_RVA)


def test_macho_arm64_decrypt_stub_is_identical_for_rva_and_preferred_va_addresses() -> None:
    with Binary(_FIXTURE, writable=False) as binary:
        binary.analyze("aaa")
        runtime_info = SelfModifyingCodePass._macho_arm64_runtime_info(binary)
        expect(runtime_info is not None, "fixture lacks verified Mach-O import stubs")
        if runtime_info is None:
            raise AssertionError("fixture lacks verified Mach-O import stubs")
        runtime_base, mprotect_stub, icache_stub = runtime_info

    build_stub = SelfModifyingCodePass._build_xor_decrypt_stub_macho_arm64
    arguments = {
        "func_size": 16,
        "key_byte": 0x5A,
        "saved_prologue": b"\x00" * 4,
        "runtime_base": runtime_base,
        "mprotect_stub_addr": mprotect_stub,
        "icache_stub_addr": icache_stub,
    }
    cave_rva = 0x508
    rva_stub = build_stub(cave_addr=cave_rva, func_addr=_TARGET_RVA, **arguments)
    preferred_va_stub = build_stub(
        cave_addr=runtime_base + cave_rva,
        func_addr=runtime_base + _TARGET_RVA,
        **arguments,
    )
    mixed_cave_va = build_stub(cave_addr=runtime_base + cave_rva, func_addr=_TARGET_RVA, **arguments)
    mixed_function_va = build_stub(cave_addr=cave_rva, func_addr=runtime_base + _TARGET_RVA, **arguments)

    expect(rva_stub is not None and preferred_va_stub is not None)
    expect(rva_stub == preferred_va_stub, "address domain changed the PC-relative stub bytes")
    expect(mixed_cave_va is None and mixed_function_va is None, "mixed RVA/VA inputs must fail closed")


def _emulate_target(  # noqa: PLR0913
    *,
    runtime_base: int,
    function_address: int,
    original_function: bytes,
    target_bytes: bytes,
    imports: tuple[int, int],
    cave_address: int | None = None,
    stub_bytes: bytes = b"",
) -> dict[str, Any]:
    emulator: Any = unicorn.Uc(UC_ARCH_ARM64, UC_MODE_ARM)  # type: ignore[attr-defined, no-untyped-call]
    emulator.mem_map(runtime_base, _IMAGE_SIZE, UC_PROT_ALL)
    emulator.mem_map(_STACK_BASE, _STACK_SIZE, UC_PROT_ALL)
    emulator.mem_map(_SENTINEL, 0x1000, UC_PROT_ALL)
    target_runtime = runtime_base + function_address
    emulator.mem_write(target_runtime, target_bytes)
    if cave_address is not None:
        emulator.mem_write(runtime_base + cave_address, stub_bytes)

    import_runtime_addresses = (runtime_base + imports[0], runtime_base + imports[1])
    for address in import_runtime_addresses:
        emulator.mem_write(address, struct.pack("<I", 0xD65F03C0))  # ret
    calls: list[tuple[int, int, int, int]] = []
    execution_pcs: list[int] = []

    def imported_function(uc: Any, address: int, _size: int, _data: Any) -> None:
        execution_pcs.append(address)
        if address not in import_runtime_addresses:
            return
        x0 = int(uc.reg_read(arm64_const.UC_ARM64_REG_X0))
        x1 = int(uc.reg_read(arm64_const.UC_ARM64_REG_X1))
        x2 = int(uc.reg_read(arm64_const.UC_ARM64_REG_X2))
        if address == import_runtime_addresses[1]:
            x2 = 0  # sys_icache_invalidate takes two arguments.
        calls.append((address - runtime_base, x0, x1, x2))
        # Model the AAPCS64 volatile register contract to ensure the decryptor
        # keeps the caller's state around both imported calls.
        # Apple reserves x18 for platform use; imported functions must leave
        # it alone even though the generic AAPCS64 caller-saved set includes it.
        for index in range(1, 18):
            uc.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0xBAD00000 + index)
        for index in range(8):
            value = int.from_bytes(bytes([0xA0 + index]) * 16, "little")
            uc.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), value)
        for index in range(16, 32):
            value = int.from_bytes(bytes([0xB0 + index]) * 16, "little")
            uc.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), value)
        uc.reg_write(arm64_const.UC_ARM64_REG_X0, 0)

    emulator.hook_add(unicorn.UC_HOOK_CODE, imported_function)
    stack_pointer = _STACK_BASE + _STACK_SIZE - 0x10
    emulator.mem_write(stack_pointer, struct.pack("<Q", _SENTINEL))
    emulator.reg_write(arm64_const.UC_ARM64_REG_SP, stack_pointer)
    for index, register in enumerate(_GENERAL_REGISTERS):
        emulator.reg_write(register, 0x1100000000000000 + index * 0x101)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X0, 0x12345678)
    emulator.reg_write(arm64_const.UC_ARM64_REG_X30, _SENTINEL)
    for index, register in enumerate(_VECTOR_REGISTERS):
        emulator.reg_write(register, int.from_bytes(bytes((index + 1,)) * 16, "little"))
    emulator.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0xA0000000)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPCR, 0)
    emulator.reg_write(arm64_const.UC_ARM64_REG_FPSR, 0)

    initial_registers = {
        register: int(emulator.reg_read(register))
        for register in (*_GENERAL_REGISTERS, *_VECTOR_REGISTERS, *_SPECIAL_REGISTERS)
        if register != arm64_const.UC_ARM64_REG_X0
    }
    try:
        emulator.emu_start(target_runtime, _SENTINEL, count=5000)
    except UcError as error:
        raise AssertionError(
            f"ARM64 execution failed at 0x{execution_pcs[-1]:x}; recent PCs: "
            f"{[hex(pc) for pc in execution_pcs[-12:]]}; imports: {calls!r}"
        ) from error
    return {
        "x0": int(emulator.reg_read(arm64_const.UC_ARM64_REG_X0)),
        "sp": int(emulator.reg_read(arm64_const.UC_ARM64_REG_SP)),
        "pc": int(emulator.reg_read(arm64_const.UC_ARM64_REG_PC)),
        "registers": {register: int(emulator.reg_read(register)) for register in initial_registers},
        "initial_registers": initial_registers,
        "target": bytes(emulator.mem_read(target_runtime, len(original_function))),
        "calls": calls,
        "initial_sp": stack_pointer,
    }


@pytest.mark.integration
def test_macho_arm64_fixed_image_self_modification_preserves_execution_and_register_state(tmp_path: Path) -> None:
    pytest.importorskip("unicorn")
    expect(hashlib.sha256(_FIXTURE.read_bytes()).hexdigest() == _FIXTURE_SHA256, "fixture changed")
    fixture_flags = struct.unpack_from("<I", _FIXTURE.read_bytes(), 24)[0]
    expect(fixture_flags & 0x200000, "fixture must retain the linker's loader-valid MH_PIE flag")
    image_path = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, image_path)

    with Binary(image_path, writable=True) as binary:
        binary.analyze("aaa")
        runtime_info = SelfModifyingCodePass._macho_arm64_runtime_info(binary)
        expect(runtime_info is not None, "fixture lacks verified Mach-O import stubs")
        if runtime_info is None:
            raise AssertionError("fixture lacks verified Mach-O import stubs")
        runtime_base, mprotect_stub, icache_stub = runtime_info
        expect(runtime_base == _RUNTIME_BASE, "unexpected preferred image base")
        target = next(item for item in binary.get_functions() if item.get("name") == "sym._encrypted_target")
        target_rva = _macho_address_to_rva(target["addr"], runtime_base)
        original_function = binary.read_bytes(target["addr"], target["size"])
        baseline = _emulate_target(
            runtime_base=_RUNTIME_BASE,
            function_address=target_rva,
            original_function=original_function,
            target_bytes=original_function,
            imports=(mprotect_stub - runtime_base, icache_stub - runtime_base),
        )

        mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
        result = mutation.apply(binary)
        records = mutation.get_records()
        expect(result["functions_encrypted"] == 1, f"no encryption mutation: {result!r}")
        expect(len(records) == 1, "expected one mutation record")
        if not records:
            raise AssertionError("expected one mutation record")
        record = records[0]
        expect(record.function_address == target["addr"], "unexpected function was encrypted")
        mutated_function = binary.read_bytes(target["addr"], target["size"])
        cave = record.metadata["cave_address"]
        stub = binary.read_bytes(cave, record.metadata["stub_size"])

        protected = _emulate_target(
            # Run the PIE image at a slide different from its preferred base.
            runtime_base=_SLID_RUNTIME_BASE,
            function_address=target_rva,
            original_function=original_function,
            target_bytes=mutated_function,
            imports=(mprotect_stub - runtime_base, icache_stub - runtime_base),
            cave_address=_macho_address_to_rva(cave, runtime_base),
            stub_bytes=stub,
        )

    expect(baseline["x0"] == protected["x0"] == _RESULT, "target result changed")
    expect(baseline["sp"] == protected["sp"] == baseline["initial_sp"], "stack pointer changed")
    expect(baseline["pc"] == protected["pc"] == _SENTINEL, "target returned to a different address")
    expect(baseline["registers"] == protected["registers"], "register or vector state changed")
    expect(baseline["target"] == protected["target"] == original_function, "decrypted bytes differ")
    expect(baseline["calls"] == [], "original target unexpectedly called runtime imports")
    target_page = (_SLID_RUNTIME_BASE + target_rva) & ~(_PAGE_SIZE - 1)
    expect(
        protected["calls"]
        == [
            (mprotect_stub - runtime_base, target_page, len(original_function), 7),
            (mprotect_stub - runtime_base, target_page, len(original_function), 5),
            (icache_stub - runtime_base, _SLID_RUNTIME_BASE + target_rva, len(original_function), 0),
        ],
        "import ABI arguments did not match mprotect and sys_icache_invalidate",
    )


@pytest.mark.parametrize("rejection", ("missing_mprotect", "missing_icache"))
def test_macho_arm64_rejects_unproven_import_contract_without_writes(tmp_path: Path, rejection: str) -> None:
    image = bytearray(_FIXTURE.read_bytes())
    token = b"mprotect" if rejection == "missing_mprotect" else b"sys_icache_invalidate"
    expect(token in image, f"fixture lacks {token.decode()} import name")
    image = bytearray(image.replace(token, b"x" * len(token)))
    path = tmp_path / f"fixture_{rejection}"
    path.write_bytes(image)
    before = path.read_bytes()
    mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        result = mutation.apply(binary)

    expect(result["functions_encrypted"] == 0, "unverified import contract was mutated")
    expect(not mutation.get_records(), "unverified import contract produced a mutation record")
    expect(path.read_bytes() == before, "unverified import contract changed the image")


def test_macho_arm64_import_resolution_uses_loader_tables_when_radare2_omits_plt_entries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with Binary(_FIXTURE, writable=False) as binary:
        binary.analyze("aaa")
        original_cmdj = binary.r2.cmdj

        def omit_import_metadata(command: str, *args: Any, **kwargs: Any) -> Any:
            if command == "iij":
                return [{"name": "mprotect"}, {"name": "sys_icache_invalidate"}]
            return original_cmdj(command, *args, **kwargs)

        monkeypatch.setattr(binary.r2, "cmdj", omit_import_metadata)
        runtime_info = SelfModifyingCodePass._macho_arm64_runtime_info(binary)

    expect(
        runtime_info == (_RUNTIME_BASE, 0x100000D14, 0x100000D08),
        "verified loader stubs were hidden by incomplete radare2 import metadata",
    )


@pytest.mark.parametrize(
    ("stub_bytes", "wrong_load"),
    (
        (struct.pack("<III", 0x90000050, 0xF9400610, 0xD61F0200), 0xF9400210),
        (struct.pack("<III", 0x90000050, 0xF9400210, 0xD61F0200), 0xF9400610),
    ),
)
def test_macho_arm64_rejects_stub_that_targets_another_import_pointer(
    tmp_path: Path, stub_bytes: bytes, wrong_load: int
) -> None:
    image = bytearray(_FIXTURE.read_bytes())
    stub_offset = image.find(stub_bytes)
    expect(stub_offset >= 0, "pinned fixture import stub changed")
    if stub_offset < 0:
        raise AssertionError("pinned fixture import stub changed")
    struct.pack_into("<I", image, stub_offset + 4, wrong_load)
    path = tmp_path / "wrong_import_pointer"
    path.write_bytes(image)
    before = path.read_bytes()
    mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        expect(SelfModifyingCodePass._macho_arm64_runtime_info(binary) is None)
        result = mutation.apply(binary)

    expect(result["functions_encrypted"] == 0)
    expect(path.read_bytes() == before, "mismatched import pointer changed the image")


def test_macho_arm64_rejects_text_sections_outside_declared_segment_file_range(tmp_path: Path) -> None:
    image = bytearray(_FIXTURE.read_bytes())
    cursor = 32
    while cursor < len(image):
        command, command_size = struct.unpack_from("<II", image, cursor)
        if command == _MACHO_LC_SEGMENT_64 and image[cursor + 8 : cursor + 24].split(b"\0", 1)[0] == b"__TEXT":
            struct.pack_into("<Q", image, cursor + 48, 0x100)
            break
        if command_size < _MACHO_LOAD_COMMAND_HEADER_SIZE:
            raise AssertionError("invalid fixture load command")
        cursor += command_size
    else:
        raise AssertionError("fixture has no __TEXT segment")

    path = tmp_path / "truncated_text_segment"
    path.write_bytes(image)
    before = path.read_bytes()
    mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})
    with Binary(path, writable=True) as binary:
        binary.analyze("aaa")
        expect(SelfModifyingCodePass._macho_arm64_runtime_info(binary) is None)
        result = mutation.apply(binary)

    expect(result["functions_encrypted"] == 0)
    expect(path.read_bytes() == before, "invalid segment bounds changed the image")


@pytest.mark.integration
@pytest.mark.parametrize("failure_offset", (0, 4))
@pytest.mark.parametrize("raises", (False, True))
def test_macho_arm64_write_failure_rolls_back_target_and_cave(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure_offset: int,
    raises: bool,
) -> None:
    image_path = tmp_path / _FIXTURE.name
    shutil.copyfile(_FIXTURE, image_path)
    original_image = image_path.read_bytes()
    mutation = SelfModifyingCodePass(config={"max_functions": 1, "probability": 1.0, "seed": 1337})

    with Binary(image_path, writable=True) as binary:
        binary.analyze("aaa")
        target = next(item for item in binary.get_functions() if item.get("name") == "sym._encrypted_target")
        original_function = binary.read_bytes(target["addr"], target["size"])
        original_write = binary.write_bytes
        failed = False

        def fail_write_once(address: int, data: bytes) -> bool:
            nonlocal failed
            if address == target["addr"] + failure_offset and not failed:
                failed = True
                if raises:
                    raise OSError("injected write failure")
                return False
            return original_write(address, data)

        monkeypatch.setattr(binary, "write_bytes", fail_write_once)
        if raises:
            with pytest.raises(OSError, match="injected write failure"):
                mutation.apply(binary)
            result = {"functions_encrypted": 0}
        else:
            result = mutation.apply(binary)
        expect(failed, "injected encrypted-body write failure was not reached")
        expect(result["functions_encrypted"] == 0, "failed write produced a mutation")
        expect(not mutation.get_records(), "failed write produced a mutation record")
        expect(
            binary.read_bytes(target["addr"], target["size"]) == original_function,
            "failed write did not roll back target bytes",
        )

    expect(image_path.read_bytes() == original_image, "failed write did not restore the full file")
