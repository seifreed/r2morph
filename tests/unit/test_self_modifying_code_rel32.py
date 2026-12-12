"""
Regression test: SelfModifyingCode must range-check its rel32 jumps.

``_build_xor_decrypt_stub`` ended the stub with ``b"\\xe9" +
struct.pack("<i", rel_offset)`` (an x86 ``jmp rel32``) without checking
that ``rel_offset`` fits in a signed 32-bit integer. ``apply`` first
builds a *provisional* stub with ``cave_addr=0`` purely to measure its
size, which makes ``rel_offset == func_addr - (stub_len + 5)``. On any
binary whose functions load above ~2 GiB (every macOS x86_64 Mach-O,
PIE ELFs, the 145-function /bin/ls used in the dynamic smoke) that
exceeds int32 and ``struct.pack`` raised
``struct.error: 'i' format requires -2147483648 <= number <=
2147483647``. The failure was contained by the pipeline's per-pass
isolation boundary, so the pass was silently non-functional on real
binaries while the test suite (tiny low-address fixtures) stayed green.

This calls the real ``_build_xor_decrypt_stub`` with real integer
arguments (no mocks, no monkeypatch). It is a pure function of its
arguments, so no binary is needed to reproduce the bug deterministically.
"""

import struct

import pytest

from r2morph.core.constants import ARCH_BITS_32
from r2morph.mutations.self_modifying_code import SelfModifyingCodePass
from tests.utils.assertions import expect

_EXPECTED_STUB_5_233 = 0xE9
_EXPECTED_PE_FAILURE_BRANCHES = 2
_EXPECTED_PE_X64_PROTECTION_CALLS = 2
_EXPECTED_X64_MPROTECT_FAILURE_CHECKS = 2


_PROLOGUE = b"\x90\x90\x90\x90\x90"


class _X64PageBinary:
    def __init__(self, permissions: str) -> None:
        self.permissions = permissions

    def get_arch_info(self) -> dict[str, object]:
        return {"format": "ELF", "arch": "x86", "bits": 64}

    def get_sections(self) -> list[dict[str, object]]:
        return [{"vaddr": 0x1000, "size": 0x2000, "perm": self.permissions}]

    def get_function_disasm(self, address: int) -> list[dict[str, int]]:
        return [{"offset": address, "size": 5}]


class _DisassemblyBinary:
    def __init__(self, disassembly: list[dict[str, object]]) -> None:
        self.disassembly = disassembly

    def get_function_disasm(self, _address: int) -> list[dict[str, object]]:
        return self.disassembly


class _ImageBinary(_DisassemblyBinary):
    def __init__(
        self,
        image_type: str,
        disassembly: list[dict[str, object]],
        binary_info: dict[str, object] | None = None,
    ) -> None:
        super().__init__(disassembly)
        self.r2 = self
        self.image_type = image_type
        self.binary_info = (
            binary_info
            if binary_info is not None
            else {"format": "elf64", "class": "ELF64", "bits": 64, "arch": "x86", "os": "linux"}
        )

    def cmdj(self, _command: str) -> dict[str, object]:
        return {
            "core": {"type": self.image_type, "format": self.binary_info.get("format", "")},
            "bin": self.binary_info,
        }


_INT32_MAX = 2147483647


def test_build_xor_decrypt_stub_far_target_returns_none() -> None:
    # func_addr far above 2**31 (typical macOS x86_64 load address);
    # with cave_addr=0 the stub's final jmp rel32 cannot be encoded.
    result = SelfModifyingCodePass()._build_xor_decrypt_stub(
        cave_addr=0,
        func_addr=0x140000000,
        func_size=64,
        key_byte=0xAB,
        saved_prologue=_PROLOGUE,
    )
    expect(not (result is not None))


def test_build_xor_decrypt_stub_near_target_builds_valid_jmp() -> None:
    func_addr = 0x140000000
    cave_addr = func_addr + 0x200  # in-range, realistic nearby cave
    stub = SelfModifyingCodePass()._build_xor_decrypt_stub(
        cave_addr=cave_addr,
        func_addr=func_addr,
        func_size=64,
        key_byte=0xAB,
        saved_prologue=_PROLOGUE,
    )
    expect(stub is not None)
    expect(stub[-5] == _EXPECTED_STUB_5_233)
    rel = struct.unpack("<i", stub[-4:])[0]
    expect(-_INT32_MAX - 1 <= rel <= _INT32_MAX)
    # rel32 is relative to the address after the 5-byte jmp.
    expect(rel == func_addr - (cave_addr + len(stub)))


def test_build_xor_decrypt_stub_preserves_sysv_entry_registers() -> None:
    stub = SelfModifyingCodePass()._build_xor_decrypt_stub(
        cave_addr=0x1200,
        func_addr=0x1000,
        func_size=64,
        key_byte=0xAB,
        saved_prologue=_PROLOGUE,
    )

    expect(stub is not None)
    expect(stub[:9] == b"\x50\x51\x52\x57\x56\x41\x50\x41\x51")
    expect(b"\x41\x5b\x41\x5a\x41\x59\x41\x58\x5e\x5f\x5a\x59\x58" in stub)


def test_fixed_x64_elf_functions_require_original_rx_pages() -> None:
    mutation = SelfModifyingCodePass()
    expect(mutation._can_encrypt_function(_X64PageBinary("r-x"), 0x1010, 0x20))
    expect(not mutation._can_encrypt_function(_X64PageBinary("rwx"), 0x1010, 0x20))


@pytest.mark.parametrize("mprotect_stub_addr", [None, 0x3000])
def test_x64_decrypt_stub_restores_rx_and_traps_on_mprotect_failure(
    mprotect_stub_addr: int | None,
) -> None:
    stub = SelfModifyingCodePass()._build_xor_decrypt_stub(
        cave_addr=0x1200,
        func_addr=0x1000,
        func_size=64,
        key_byte=0xAB,
        saved_prologue=_PROLOGUE,
        mprotect_stub_addr=mprotect_stub_addr,
    )

    expect(stub is not None, "the bounded x64 decryptor should be generated")
    if stub is None:
        return

    make_writable = stub.find(b"\xba\x07\x00\x00\x00")
    restore_rx = stub.find(b"\xba\x05\x00\x00\x00")
    expect(
        make_writable >= 0 and restore_rx > make_writable,
        "the target page must transition RWX for decryption and return to RX",
    )
    expect(
        stub.count(b"\x85\xc0\x0f\x88") == _EXPECTED_X64_MPROTECT_FAILURE_CHECKS,
        "both mprotect failures must trap",
    )
    expect(stub[-5] == _EXPECTED_STUB_5_233, "the function trampoline must remain the final instruction")
    expect(b"\xeb\x02\x0f\x0b" in stub, "mprotect failures must reach a trap")


def test_build_xor_decrypt_stub_x86_uses_linux_i386_syscalls_and_preserves_state() -> None:
    func_addr = 0x08049000
    cave_addr = 0x0804A000
    stub = SelfModifyingCodePass._build_xor_decrypt_stub_x86(
        cave_addr=cave_addr,
        func_addr=func_addr,
        func_size=32,
        key_byte=0xAB,
        saved_prologue=_PROLOGUE,
    )

    expect(stub is not None)
    expect(stub[:2] == b"\x9c\x60")  # pushfd; pushad
    expect(b"\xb8\x7d\x00\x00\x00\xcd\x80" in stub)  # mprotect(2), i386 ABI
    expect(b"\x80\x36\xab\x46\x49\x75\xf9" in stub)
    expect(stub[-7:-5] == b"\x61\x9d")  # popad; popfd before the trampoline
    expect(stub[-5] == _EXPECTED_STUB_5_233)


def test_build_pe_x86_stub_distinguishes_protection_failure_stages() -> None:
    stub = SelfModifyingCodePass._build_xor_decrypt_stub_pe_x86(
        cave_addr=0x1000,
        func_addr=0x2000,
        func_size=32,
        key_byte=0xAB,
        saved_prologue=_PROLOGUE,
        image_base=0x400000,
        image_size=0x20000,
        virtual_protect_iat=0x4071B4,
        address_base=0,
    )
    va_stub = SelfModifyingCodePass._build_xor_decrypt_stub_pe_x86(
        cave_addr=0x401000,
        func_addr=0x402000,
        func_size=32,
        key_byte=0xAB,
        saved_prologue=_PROLOGUE,
        image_base=0x400000,
        image_size=0x20000,
        virtual_protect_iat=0x4071B4,
        address_base=0x400000,
    )
    unsupported_base = SelfModifyingCodePass._build_xor_decrypt_stub_pe_x86(
        cave_addr=0x1000,
        func_addr=0x2000,
        func_size=32,
        key_byte=0xAB,
        saved_prologue=_PROLOGUE,
        image_base=0x400000,
        image_size=0x20000,
        virtual_protect_iat=0x4071B4,
        address_base=0x500000,
    )

    expect(stub is not None and va_stub == stub and unsupported_base is None)
    branch_prefix = b"\x85\xc0\x0f\x84"
    branch_positions = []
    position = 0
    while (position := stub.find(branch_prefix, position)) >= 0:
        branch_positions.append(position)
        position += len(branch_prefix)
    targets = [position + 8 + struct.unpack_from("<i", stub, position + 4)[0] for position in branch_positions]

    expect(len(targets) == _EXPECTED_PE_FAILURE_BRANCHES and targets[0] != targets[1])
    expect(stub[targets[0] : targets[0] + 3] == b"\xcc\xeb\xfd")
    expect(stub[targets[1] : targets[1] + 4] == b"\x0f\x0b\xeb\xfc")


def test_build_pe_x64_stub_uses_rip_relative_iat_and_distinct_failure_traps() -> None:
    image_base = 0x140000000
    cave_rva = 0x1000
    function_rva = 0x2000
    iat_va = image_base + 0x8298
    stub = SelfModifyingCodePass._build_xor_decrypt_stub_pe_x64(
        cave_addr=cave_rva,
        func_addr=function_rva,
        func_size=32,
        key_byte=0xAB,
        saved_prologue=_PROLOGUE,
        image_base=image_base,
        image_size=0x25000,
        virtual_protect_iat=iat_va,
        address_base=0,
    )
    va_stub = SelfModifyingCodePass._build_xor_decrypt_stub_pe_x64(
        cave_addr=image_base + cave_rva,
        func_addr=image_base + function_rva,
        func_size=32,
        key_byte=0xAB,
        saved_prologue=_PROLOGUE,
        image_base=image_base,
        image_size=0x25000,
        virtual_protect_iat=iat_va,
        address_base=image_base,
    )

    expect(stub is not None and va_stub == stub)
    expect(stub.startswith(b"\x9c\x50\x51\x52\x57\x56\x55\x41\x50"))
    expect(b"\x48\x0f\xae\x44\x24\x20" in stub)  # aligned FXSAVE64 outside shadow space
    expect(b"\x48\x0f\xae\x4c\x24\x20" in stub)  # restore XMM and x87 input state
    push_count = 11  # pushfq + rax, rcx, rdx, rdi, rsi, rbp, r8-r11
    shadow_space_size = 32
    fxsave_area_size = 512
    old_protection_offset = 544
    stack_alignment = 16
    stack_reservation = 576
    rsp_before_call_mod16 = (8 - push_count * 8 - stack_reservation) % stack_alignment
    expect(rsp_before_call_mod16 == 0)
    expect(shadow_space_size <= shadow_space_size + fxsave_area_size <= old_protection_offset <= stack_reservation)
    expect((rsp_before_call_mod16 + shadow_space_size) % stack_alignment == 0)

    call_positions = []
    position = 0
    while (position := stub.find(b"\xff\x15", position)) >= 0:
        call_positions.append(position)
        position += 2
    expect(len(call_positions) == _EXPECTED_PE_X64_PROTECTION_CALLS)
    expect(
        [
            image_base + cave_rva + position + 6 + struct.unpack_from("<i", stub, position + 2)[0]
            for position in call_positions
        ]
        == [iat_va, iat_va]
    )

    branch_prefix = b"\x85\xc0\x0f\x84"
    branch_positions = []
    position = 0
    while (position := stub.find(branch_prefix, position)) >= 0:
        branch_positions.append(position)
        position += len(branch_prefix)
    targets = [position + 8 + struct.unpack_from("<i", stub, position + 4)[0] for position in branch_positions]
    expect(len(targets) == _EXPECTED_PE_FAILURE_BRANCHES and targets[0] != targets[1])
    expect(stub[targets[0] : targets[0] + 3] == b"\xcc\xeb\xfd")
    expect(stub[targets[1] : targets[1] + 4] == b"\x0f\x0b\xeb\xfc")
    expect(stub[-12] == _EXPECTED_STUB_5_233)  # rel32 trampoline before the two failure traps


def test_build_pe_x64_stub_fails_closed_for_out_of_image_or_far_iat() -> None:
    args = {
        "cave_addr": 0x1000,
        "func_addr": 0x2000,
        "func_size": 32,
        "key_byte": 0xAB,
        "saved_prologue": _PROLOGUE,
        "image_base": 0x140000000,
        "image_size": 0x25000,
        "virtual_protect_iat": 0x140008298,
        "address_base": 0,
    }
    expect(SelfModifyingCodePass._build_xor_decrypt_stub_pe_x64(**{**args, "func_addr": 0x3FF0}) is None)
    expect(
        SelfModifyingCodePass._build_xor_decrypt_stub_pe_x64(**{**args, "virtual_protect_iat": 0x140008298 + (1 << 31)})
        is None
    )


def test_straight_line_body_rejects_calls_and_rip_relative_access() -> None:
    pass_obj = SelfModifyingCodePass()

    call_body = _DisassemblyBinary([{"disasm": "call 0x2000"}])
    rip_body = _DisassemblyBinary([{"disasm": "mov rax, [rip + 0x10]"}])

    expect(not pass_obj._has_straight_line_body(call_body, 0x1000))
    expect(not pass_obj._has_straight_line_body(rip_body, 0x1000))


def test_straight_line_body_requires_contiguous_return_terminated_function() -> None:
    body = _DisassemblyBinary(
        [
            {"offset": 0x1000, "size": 5, "disasm": "push rbp"},
            {"offset": 0x1005, "size": 1, "disasm": "ret"},
        ]
    )
    expect(SelfModifyingCodePass()._has_straight_line_body(body, 0x1000, 6))


def test_position_fixed_image_rejects_dynamic_image() -> None:
    binary = _ImageBinary("DYN (Position-Independent executable)", [])

    expect(not SelfModifyingCodePass()._is_position_fixed_image(binary))


def test_position_fixed_image_rejects_non_linux_elf64_x86_target() -> None:
    unsupported_targets = (
        {"format": "pe", "class": "PE32+", "bits": 64, "arch": "x86", "os": "windows"},
        {"format": "mach0", "class": "MACH064", "bits": 64, "arch": "x86", "os": "darwin"},
        {"format": "elf32", "class": "ELF32", "bits": 32, "arch": "arm", "os": "linux"},
        {},
    )
    for target in unsupported_targets:
        binary = _ImageBinary("EXEC (Executable file)", [], target)
        expect(not SelfModifyingCodePass()._is_position_fixed_image(binary))


def test_position_fixed_image_accepts_linux_elf32_x86() -> None:
    binary = _ImageBinary(
        "EXEC (Executable file)",
        [],
        {"format": "elf32", "class": "ELF32", "bits": 32, "arch": "x86", "os": "linux"},
    )

    expect(SelfModifyingCodePass()._position_fixed_image_bits(binary) == ARCH_BITS_32)
