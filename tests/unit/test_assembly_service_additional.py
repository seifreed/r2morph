from pathlib import Path
from types import SimpleNamespace

import pytest

from r2morph.core.assembly import AssemblyService
from r2morph.core.binary import Binary
from tests.utils.assertions import expect


def test_assembly_service_fallbacks():
    asm_service = AssemblyService()

    expect(asm_service._assemble_movzx_movsx_fallback("movzx eax, bl") is not None)
    expect(asm_service._assemble_movzx_movsx_fallback("movsx eax, bl") is not None)
    expect(not (asm_service._assemble_movzx_movsx_fallback("movzx foo, bar") is not None))


def test_assembly_service_normalizes_arm64_stack_offsets() -> None:
    expect(AssemblyService()._normalize_assembly_syntax("ldr w1, [sp+0xc]") == "ldr w1, [sp, 0xc]")


def test_movd_fallback_encodes_xmm_to_gp_register() -> None:
    expect(AssemblyService._assemble_movd_fallback("movd edx, xmm6") == b"\x66\x0f\x7e\xf2")


def test_movd_fallback_encodes_extended_gp_and_xmm_registers() -> None:
    expect(AssemblyService._assemble_movd_fallback("movd r9d, xmm6") == b"\x66\x41\x0f\x7e\xf1")
    expect(AssemblyService._assemble_movd_fallback("movd xmm6, r9d") == b"\x66\x41\x0f\x6e\xf1")
    expect(AssemblyService._assemble_movd_fallback("movd r9d, xmm8") == b"\x66\x45\x0f\x7e\xc1")


def test_assembly_service_uses_extended_movd_fallback_when_r2_rejects_it() -> None:
    binary = SimpleNamespace(
        r2=SimpleNamespace(cmd=lambda _: ""),
        _resolve_symbolic_vars=lambda instruction, _: instruction,
    )

    expect(AssemblyService().assemble(binary, "movd r9d, xmm6") == b"\x66\x41\x0f\x7e\xf1")


def test_assembly_service_resolve_symbolic_vars():
    binary_path = Path("fixtures/dataset/elf_x86_64")
    if not binary_path.exists():
        pytest.skip("ELF binary not available")

    with Binary(binary_path) as bin_obj:
        asm_service = AssemblyService()
        resolved = asm_service._resolve_symbolic_vars(bin_obj, "mov eax, [arg_10h]")

    expect(not ("rsp" not in resolved.lower()))
