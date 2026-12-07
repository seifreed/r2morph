"""Normalize the RVA/VA address forms returned for PE ARM64 by radare2."""

_IMAGE_BASE = 0x140000000


def pe_arm64_va(address: int) -> int:
    return address if address >= _IMAGE_BASE else _IMAGE_BASE + address


def pe_arm64_rva(address: int) -> int:
    return address - _IMAGE_BASE if address >= _IMAGE_BASE else address


def pe_arm64_address(rva: int, text_vaddr: int, text_rva: int = 0x1000) -> int:
    """Return the address in the convention used by the analyzed .text section."""
    return text_vaddr + rva - text_rva
