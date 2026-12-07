"""Address normalization for PE fixtures across radare2 versions."""

from __future__ import annotations

from typing import Any


def pe_rva(address: int, image_base: int) -> int:
    """Normalize an RVA or an absolute PE VA to an RVA."""
    return address - image_base if address >= image_base else address


def pe_va(address: int, image_base: int) -> int:
    """Normalize an RVA or an absolute PE VA to an absolute VA."""
    return image_base + pe_rva(address, image_base)


def pe_section_address(section: dict[str, Any], address: int, image_base: int) -> int:
    """Use the same address coordinates as a radare2-reported section."""
    section_address = int(section["vaddr"])
    return pe_va(address, image_base) if section_address >= image_base else pe_rva(address, image_base)


def pe_section_file_offset(section: dict[str, Any], address: int, image_base: int) -> int:
    """Map a section-contained PE RVA/VA to its file offset."""
    return int(section["paddr"]) + pe_rva(address, image_base) - pe_rva(int(section["vaddr"]), image_base)
