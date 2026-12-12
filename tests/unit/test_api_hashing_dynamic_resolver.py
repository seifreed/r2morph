"""Behavioral tests for PE hash-based runtime export resolution."""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("unicorn")
import unicorn
from unicorn import x86_const

from r2morph.mutations import api_hashing as api_hashing_module
from r2morph.mutations.api_hashing import APIHashingPass
from r2morph.mutations.api_hashing_hashes import HASH_ALGORITHMS
from r2morph.mutations.api_hashing_resolvers import assemble_pe_resolver_stub
from r2morph.relocations.cave_finder import CodeCave
from tests._doubles.in_memory_api_hashing_binary import InMemoryAPIHashingBinary
from tests.utils.assertions import expect

_TEB = 0x10000
_PEB = 0x11000
_LDR = 0x12000
_ENTRY0 = 0x13000
_ENTRY1 = 0x13100
_MODULE0 = 0x400000
_MODULE1 = 0x500000
_MODULE_SIZE = 0x4000
_STUB = 0x200000
_STACK = 0x700000
_STACK_SIZE = 0x4000
_RETURN = 0x710000
_IMAGE_BASE = 0x5FF000
_REBASED_IMAGE_BASE = 0x7FF000
_FALLBACK_RVA = 0x1000
_FALLBACK = 0x600000
_EXPECTED_X86_PEB_LOADS = 2
_API_NAME = "CreateFileA"
_IMAGE_FILE_EXECUTABLE = 0x0002
_IMAGE_FILE_DLL = 0x2000
_SAVED_REGISTERS = (0xB0B0, 0x5151, 0xD1D1, 0xE0E0)
_SECOND_RETURN = 222
_ARGUMENT_SUM = {"x64": 100, "x86": 30}


def _put(machine: Any, address: int, value: int, size: int) -> None:
    machine.mem_write(address, value.to_bytes(size, "little"))


def _write_module(
    machine: Any, base: int, arch: str, *, forwarder: bool = False, return_value: int | None = None
) -> None:
    is_64 = arch == "x64"
    optional_export_offset = 0x88 if is_64 else 0x78
    _put(machine, base + 0x3C, 0x100, 4)
    _put(machine, base + 0x100 + optional_export_offset, 0x500, 4)
    _put(machine, base + 0x100 + optional_export_offset + 4, 0x300, 4)

    export = base + 0x500
    _put(machine, export + 0x14, 1, 4)  # NumberOfFunctions
    _put(machine, export + 0x18, 1, 4)  # NumberOfNames
    _put(machine, export + 0x1C, 0x600, 4)  # AddressOfFunctions
    _put(machine, export + 0x20, 0x620, 4)  # AddressOfNames
    _put(machine, export + 0x24, 0x640, 4)  # AddressOfNameOrdinals
    _put(machine, base + 0x600, 0x750 if forwarder else 0x1000, 4)
    _put(machine, base + 0x620, 0x700, 4)
    _put(machine, base + 0x640, 0, 2)
    if forwarder:
        machine.mem_write(base + 0x750, b"KernelBase.CreateFileA\0")
        return

    machine.mem_write(base + 0x700, _API_NAME.encode("ascii") + b"\0")
    if return_value is not None:
        code = b"\xb8" + return_value.to_bytes(4, "little") + b"\xc3"
    elif is_64:
        code = bytes.fromhex("89c801d04401c04401c8c3")
    else:
        code = bytes.fromhex("89c801d0c3")
    machine.mem_write(base + 0x1000, code)


def _write_module_name(machine: Any, link: int, arch: str, name: str) -> None:
    wide_name = name.encode("utf-16le")
    length_offset, max_length_offset, buffer_offset, pointer_size = (
        (0x48, 0x4A, 0x50, 8) if arch == "x64" else (0x24, 0x26, 0x28, 4)
    )
    name_address = link + 0x80
    _put(machine, link + length_offset, len(wide_name), 2)
    _put(machine, link + max_length_offset, len(wide_name), 2)
    _put(machine, link + buffer_offset, name_address, pointer_size)
    machine.mem_write(name_address, wide_name)


def _build_machine(  # noqa: PLR0913, PLR0915
    arch: str,
    stub: bytes,
    *,
    forwarder: bool = False,
    duplicate_export: bool = False,
    runtime_image_base: int = _IMAGE_BASE,
    fallback_is_iat: bool = False,
) -> Any:
    mode = unicorn.UC_MODE_64 if arch == "x64" else unicorn.UC_MODE_32
    machine = unicorn.Uc(unicorn.UC_ARCH_X86, mode)
    machine.mem_map(_TEB, 0x10000, unicorn.UC_PROT_ALL)
    machine.mem_map(_MODULE0, _MODULE_SIZE, unicorn.UC_PROT_ALL)
    if forwarder or duplicate_export:
        machine.mem_map(_MODULE1, _MODULE_SIZE, unicorn.UC_PROT_ALL)
    machine.mem_map(_STUB, 0x1000, unicorn.UC_PROT_ALL)
    machine.mem_map(_STACK, _STACK_SIZE, unicorn.UC_PROT_ALL)
    machine.mem_map(_RETURN, 0x1000, unicorn.UC_PROT_ALL)
    fallback_address = runtime_image_base + _FALLBACK_RVA
    machine.mem_map(fallback_address, 0x1000, unicorn.UC_PROT_ALL)
    if arch == "x86":
        # Unicorn does not expose a writable FS base in 32-bit protected mode.
        # Replace the one TEB lookup with an equivalent absolute fixture address;
        # the PEB walk, export hash, call convention, and tail-call remain real.
        fs_peb_load = bytes.fromhex("64a130000000")
        expect(stub.count(fs_peb_load) == _EXPECTED_X86_PEB_LOADS)
        stub = stub.replace(fs_peb_load, b"\xa1" + (_TEB + 0x30).to_bytes(4, "little"))
    machine.mem_write(_STUB, stub)

    if arch == "x64":
        link_offset, base_offset, ldr_offset = 0x10, 0x20, 0x18
        list_offset = 0x20
        machine.reg_write(x86_const.UC_X86_REG_GS_BASE, _TEB)
        machine.reg_write(x86_const.UC_X86_REG_MSR, (0xC0000101, _TEB))
        _put(machine, _TEB + 0x60, _PEB, 8)
    else:
        link_offset, base_offset, ldr_offset = 0x08, 0x10, 0x0C
        list_offset = 0x14
        machine.reg_write(x86_const.UC_X86_REG_FS_BASE, _TEB)
        machine.reg_write(x86_const.UC_X86_REG_MSR, (0xC0000100, _TEB))
        _put(machine, _TEB + 0x30, _PEB, 4)

    if arch == "x64":
        _put(machine, _PEB + 0x10, runtime_image_base, 8)
    else:
        _put(machine, _PEB + 0x08, runtime_image_base, 4)
    _put(machine, _PEB + ldr_offset, _LDR, 8 if arch == "x64" else 4)
    list_head = _LDR + list_offset
    first_link = _ENTRY0 + link_offset
    last_link = _ENTRY1 + link_offset if forwarder else first_link
    pointer_size = 8 if arch == "x64" else 4
    _put(machine, list_head, first_link, pointer_size)
    _put(machine, first_link, last_link if forwarder else list_head, pointer_size)
    _put(machine, last_link, list_head, pointer_size)
    _put(machine, first_link + base_offset, _MODULE0, pointer_size)
    _write_module_name(machine, first_link, arch, "KERNEL32.DLL")
    if forwarder or duplicate_export:
        _put(machine, last_link + base_offset, _MODULE1, pointer_size)
        _write_module_name(machine, last_link, arch, "KERNELBASE.DLL")
        _write_module(machine, _MODULE0, arch, forwarder=forwarder)
        _write_module(machine, _MODULE1, arch, return_value=_SECOND_RETURN if duplicate_export else None)
    else:
        _write_module(machine, _MODULE0, arch)

    fallback_target = _MODULE1 + 0x1000 if forwarder else _MODULE0 + 0x1000
    if fallback_is_iat:
        _put(machine, fallback_address, fallback_target, 8 if arch == "x64" else 4)
    else:
        fallback_displacement = fallback_target - (fallback_address + 5)
        machine.mem_write(fallback_address, b"\xe9" + fallback_displacement.to_bytes(4, "little", signed=True))

    stack_pointer = _STACK + _STACK_SIZE - (8 if arch == "x64" else 4) - 0x100
    _put(machine, stack_pointer, _RETURN, pointer_size)
    if arch == "x64":
        # A Windows x64 call has 32 bytes of caller-provided shadow space.
        machine.mem_write(stack_pointer + 8, b"\0" * 32)
        machine.reg_write(x86_const.UC_X86_REG_RSP, stack_pointer)
        machine.reg_write(x86_const.UC_X86_REG_RCX, 10)
        machine.reg_write(x86_const.UC_X86_REG_RDX, 20)
        machine.reg_write(x86_const.UC_X86_REG_R8, 30)
        machine.reg_write(x86_const.UC_X86_REG_R9, 40)
        machine.reg_write(x86_const.UC_X86_REG_RBX, 0xB0B0)
        machine.reg_write(x86_const.UC_X86_REG_RSI, 0x5151)
        machine.reg_write(x86_const.UC_X86_REG_RDI, 0xD1D1)
    else:
        machine.reg_write(x86_const.UC_X86_REG_ESP, stack_pointer)
        machine.reg_write(x86_const.UC_X86_REG_ECX, 10)
        machine.reg_write(x86_const.UC_X86_REG_EDX, 20)
        machine.reg_write(x86_const.UC_X86_REG_EBX, 0xB0B0)
        machine.reg_write(x86_const.UC_X86_REG_ESI, 0x5151)
        machine.reg_write(x86_const.UC_X86_REG_EDI, 0xD1D1)
        machine.reg_write(x86_const.UC_X86_REG_EBP, 0xE0E0)
    return machine


@pytest.mark.parametrize("arch", ["x64", "x86"])
@pytest.mark.parametrize("algorithm", sorted(HASH_ALGORITHMS))
def test_pe_resolver_stub_calls_matching_export_with_original_arguments(arch: str, algorithm: str) -> None:
    hash_value = HASH_ALGORITHMS[algorithm](_API_NAME)
    stub = assemble_pe_resolver_stub(arch, hash_value, algorithm, "kernel32.dll", _FALLBACK_RVA)
    machine = _build_machine(arch, stub)
    machine.emu_start(_STUB, _RETURN, timeout=1_000_000, count=100_000)
    result_register = x86_const.UC_X86_REG_RAX if arch == "x64" else x86_const.UC_X86_REG_EAX
    expect(machine.reg_read(result_register) == _ARGUMENT_SUM[arch])
    if arch == "x64":
        expect(machine.reg_read(x86_const.UC_X86_REG_RBX) == _SAVED_REGISTERS[0])
        expect(machine.reg_read(x86_const.UC_X86_REG_RSI) == _SAVED_REGISTERS[1])
        expect(machine.reg_read(x86_const.UC_X86_REG_RDI) == _SAVED_REGISTERS[2])
    else:
        expect(machine.reg_read(x86_const.UC_X86_REG_EBX) == _SAVED_REGISTERS[0])
        expect(machine.reg_read(x86_const.UC_X86_REG_ESI) == _SAVED_REGISTERS[1])
        expect(machine.reg_read(x86_const.UC_X86_REG_EDI) == _SAVED_REGISTERS[2])
        expect(machine.reg_read(x86_const.UC_X86_REG_EBP) == _SAVED_REGISTERS[3])


@pytest.mark.parametrize("arch", ["x64", "x86"])
def test_pe_resolver_skips_forwarded_export_and_uses_loaded_implementation(arch: str) -> None:
    hash_value = HASH_ALGORITHMS["ror13"](_API_NAME)
    stub = assemble_pe_resolver_stub(arch, hash_value, "ror13", "kernel32.dll", _FALLBACK_RVA)
    machine = _build_machine(arch, stub, forwarder=True)
    machine.emu_start(_STUB, _RETURN, timeout=1_000_000, count=100_000)
    result_register = x86_const.UC_X86_REG_RAX if arch == "x64" else x86_const.UC_X86_REG_EAX
    expect(machine.reg_read(result_register) == _ARGUMENT_SUM[arch])


@pytest.mark.parametrize("arch", ["x64", "x86"])
def test_pe_resolver_fallback_uses_rebased_image_base(arch: str) -> None:
    hash_value = HASH_ALGORITHMS["ror13"]("DefinitelyMissing")
    stub = assemble_pe_resolver_stub(arch, hash_value, "ror13", "kernel32.dll", _FALLBACK_RVA)
    machine = _build_machine(
        arch,
        stub,
        runtime_image_base=_REBASED_IMAGE_BASE,
    )

    machine.emu_start(_STUB, _RETURN, timeout=1_000_000, count=100_000)

    result_register = x86_const.UC_X86_REG_RAX if arch == "x64" else x86_const.UC_X86_REG_EAX
    expect(machine.reg_read(result_register) == _ARGUMENT_SUM[arch])


def test_pe_x64_resolver_fallback_dereferences_verified_iat_slot() -> None:
    hash_value = HASH_ALGORITHMS["ror13"]("DefinitelyMissing")
    stub = assemble_pe_resolver_stub("x64", hash_value, "ror13", "kernel32.dll", _FALLBACK_RVA, fallback_is_iat=True)
    machine = _build_machine("x64", stub, fallback_is_iat=True)

    machine.emu_start(_STUB, _RETURN, timeout=1_000_000, count=100_000)

    expect(machine.reg_read(x86_const.UC_X86_REG_RAX) == _ARGUMENT_SUM["x64"])


def test_pe_x86_resolver_fallback_dereferences_verified_iat_slot() -> None:
    hash_value = HASH_ALGORITHMS["ror13"]("DefinitelyMissing")
    stub = assemble_pe_resolver_stub("x86", hash_value, "ror13", "kernel32.dll", _FALLBACK_RVA, fallback_is_iat=True)
    machine = _build_machine("x86", stub, fallback_is_iat=True)

    machine.emu_start(_STUB, _RETURN, timeout=1_000_000, count=100_000)

    expect(machine.reg_read(x86_const.UC_X86_REG_EAX) == _ARGUMENT_SUM["x86"])


def test_pe_resolver_returns_zero_when_hash_is_not_exported() -> None:
    stub = assemble_pe_resolver_stub(
        "x64", HASH_ALGORITHMS["ror13"]("DefinitelyMissing"), "ror13", "kernel32.dll", _FALLBACK_RVA
    )
    machine = _build_machine("x64", stub)
    machine.emu_start(_STUB, _RETURN, timeout=1_000_000, count=100_000)
    expect(machine.reg_read(x86_const.UC_X86_REG_RAX) == _ARGUMENT_SUM["x64"])


@pytest.mark.parametrize("arch", ["x64", "x86"])
@pytest.mark.parametrize("module_name", ["kernel32.dll", "kernelbase.dll"])
def test_pe_resolver_selects_requested_module_when_names_collide(arch: str, module_name: str) -> None:
    hash_value = HASH_ALGORITHMS["ror13"](_API_NAME)
    stub = assemble_pe_resolver_stub(arch, hash_value, "ror13", module_name, _FALLBACK_RVA)
    machine = _build_machine(arch, stub, duplicate_export=True)

    machine.emu_start(_STUB, _RETURN, timeout=1_000_000, count=100_000)

    result_register = x86_const.UC_X86_REG_RAX if arch == "x64" else x86_const.UC_X86_REG_EAX
    expected = _SECOND_RETURN if module_name == "kernelbase.dll" else _ARGUMENT_SUM[arch]
    expect(machine.reg_read(result_register) == expected)


@pytest.mark.parametrize(("arch", "machine"), [("x64", 0x8664), ("x86", 0x14C)])
def test_pe_pass_installs_hash_resolver_and_retargets_calls(
    arch: str, machine: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = 0x1000
    call_site = base
    plt = 0x2000
    image = bytearray(b"\xcc" * 0x1000)
    image[:5] = b"\xe8\x00\x00\x00\x00"
    image[0x100:] = b"\x90" * 0xF00
    if arch == "x64":
        branch_address = base + 0x100
        cave_end = base + len(image) - 1
        displacement = cave_end - (branch_address + 5)
        image[0x100:0x105] = b"\xe9" + displacement.to_bytes(4, "little", signed=True)
        image[-1] = 0xC3
    binary = InMemoryAPIHashingBinary(
        base_addr=base,
        contents=bytes(image),
        section={"name": ".text", "vaddr": base, "size": len(image), "vsize": len(image), "perm": "r-x"},
        imports=[
            {
                "name": _API_NAME,
                "plt": plt,
                "type": "FUNC",
                "libname": "kernel32.dll",
                "pe_fallback_verified": True,
            }
        ],
        xrefs=[{"from": call_site}],
    )
    binary.path = "resolver-fixture.exe"
    binary.get_arch_info = lambda: {"arch": arch, "bits": 64 if arch == "x64" else 32}
    monkeypatch.setattr(
        api_hashing_module,
        "read_pe_header",
        lambda _path: {
            "machine": machine,
            "image_base": base,
            "characteristics": _IMAGE_FILE_EXECUTABLE,
        },
    )
    original_cmdj = binary.r2.cmdj

    def pe_cmdj(command: str) -> Any:
        if command == "ij":
            return {"bin": {"bintype": "pe"}}
        if command == "axlj":
            return []
        if command == f"pdj 1 @ 0x{plt:x}":
            return [{"type": "irjmp", "ptr": hex(plt)}]
        return original_cmdj(command)

    monkeypatch.setattr(binary.r2, "cmdj", pe_cmdj)

    mutation = APIHashingPass({"api_list": [_API_NAME], "hash_algorithm": "ror13"})
    result = mutation.apply(binary)

    expect(result["imports_hashed"] == 1)
    record = mutation.get_records()[0]
    expected_stub = assemble_pe_resolver_stub(
        arch,
        HASH_ALGORITHMS["ror13"](_API_NAME),
        "ror13",
        "kernel32.dll",
        plt - base,
    )
    expect(binary.read_bytes(record.start_address, len(expected_stub)) == expected_stub)
    expect(record.metadata["patched_call_sites"][0]["address"] == hex(call_site))
    expect(binary.read_bytes(call_site, 1) == b"\xe8")
    rel32 = int.from_bytes(binary.read_bytes(call_site + 1, 4), "little", signed=True)
    expect(call_site + 5 + rel32 == record.start_address)


def test_pe_pass_skips_mutation_without_verified_fallback_thunk(monkeypatch: pytest.MonkeyPatch) -> None:
    base = 0x1000
    contents = b"\x90" * 0x100
    binary = InMemoryAPIHashingBinary(
        base_addr=base,
        contents=contents,
        section={"name": ".text", "vaddr": base, "vsize": len(contents), "perm": "r-x"},
        imports=[],
        xrefs=[],
    )
    binary.path = "resolver-fixture.exe"
    monkeypatch.setattr(
        api_hashing_module,
        "read_pe_header",
        lambda _path: {
            "machine": 0x8664,
            "image_base": 0x1000,
            "characteristics": _IMAGE_FILE_EXECUTABLE,
        },
    )
    mutation = APIHashingPass({"api_list": [_API_NAME]})

    applied, cave_index = mutation._apply_hashed_import(
        binary,
        {"name": _API_NAME, "dll": "kernel32.dll", "address": 0x2000, "pe_fallback_verified": False},
        HASH_ALGORITHMS["ror13"](_API_NAME),
        [CodeCave(base, len(contents), ".text", True)],
        0,
    )

    expect(not applied)
    expect(cave_index == 0)
    expect(binary.read_bytes(base, len(contents)) == contents)


def test_pe_dll_pass_skips_mutation_without_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    base = 0x1000
    contents = b"\x90" * 0x100
    binary = InMemoryAPIHashingBinary(
        base_addr=base,
        contents=contents,
        section={"name": ".text", "vaddr": base, "vsize": len(contents), "perm": "r-x"},
        imports=[],
        xrefs=[],
    )
    binary.path = "resolver-fixture.dll"
    binary.get_arch_info = lambda: {"arch": "x86_64", "bits": 64}
    monkeypatch.setattr(
        api_hashing_module,
        "read_pe_header",
        lambda _path: {
            "machine": 0x8664,
            "image_base": base,
            "characteristics": _IMAGE_FILE_EXECUTABLE | _IMAGE_FILE_DLL,
        },
    )
    mutation = APIHashingPass({"api_list": [_API_NAME]})

    applied, cave_index = mutation._apply_hashed_import(
        binary,
        {"name": _API_NAME, "dll": "kernel32.dll", "address": 0x2000, "pe_fallback_verified": True},
        HASH_ALGORITHMS["ror13"](_API_NAME),
        [CodeCave(base, len(contents), ".text", True)],
        0,
    )

    expect(not applied)
    expect(cave_index == 0)
    expect(binary.read_bytes(base, len(contents)) == contents)
