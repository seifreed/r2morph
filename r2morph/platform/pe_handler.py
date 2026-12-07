"""
PE (Portable Executable) format specific handling.

Handles:
- Checksum fixes
- Section manipulation
- Import/Export table integrity
- Relocation directory validation
- PE header repair after mutations
"""

import importlib
import logging
from pathlib import Path
from typing import Any

from r2morph.platform.pe_handler_parsing import (
    calculate_pe_checksum,
    calculate_simple_checksum,
    get_checksum_offset,
    get_sections_fallback,
    read_pe_header,
    seek_to_pe_header,
)
from r2morph.platform.pe_handler_projection import (
    project_exports,
    project_imports,
    project_relocations,
)
from r2morph.platform.pe_handler_repair import (
    fix_checksum as repair_fix_checksum,
)
from r2morph.platform.pe_handler_repair import (
    fix_exports as repair_fix_exports,
)
from r2morph.platform.pe_handler_repair import (
    fix_imports as repair_fix_imports,
)
from r2morph.platform.pe_handler_repair import (
    fix_resources as repair_fix_resources,
)
from r2morph.platform.pe_handler_repair import (
    full_repair as repair_full_repair,
)
from r2morph.platform.pe_handler_repair import (
    get_stored_checksum as repair_get_stored_checksum,
)
from r2morph.platform.pe_handler_repair import (
    refresh_headers as repair_refresh_headers,
)
from r2morph.platform.pe_handler_repair import (
    repair_integrity as repair_repair_integrity,
)
from r2morph.platform.pe_handler_repair import (
    validate_integrity as repair_validate_integrity,
)

logger = logging.getLogger(__name__)

try:
    lief: Any = importlib.import_module("lief")
except ImportError:
    lief = None

LIEF_AVAILABLE = lief is not None
_PE32_PLUS_POINTER_SIZE = 8


class PEHandler:
    """
    Handles PE-specific operations.

    - Checksum fixes
    - Section manipulation
    - Import table updates
    - Resource preservation
    - Relocation directory repair
    """

    def __init__(self, binary_path: Path):
        """
        Initialize PE handler.

        Args:
            binary_path: Path to PE file
        """
        self.binary_path = binary_path
        self._binary: Any = None
        self._pe_offset: int | None = None
        self._sections_cache: list[dict[str, Any]] | None = None

    def _parse_lief(self) -> Any:
        if lief is None:
            return None
        try:
            binary = lief.parse(str(self.binary_path))
            if isinstance(binary, lief.PE.Binary):
                self._binary = binary
                return binary
            return None
        except Exception as e:
            logger.error(f"Failed to parse PE with LIEF: {e}")
            return None

    def _read_pe_header(self) -> dict[str, Any] | None:
        """Read PE header information."""
        header = read_pe_header(self.binary_path)
        if header is not None:
            self._pe_offset = header["pe_offset"]
        return header

    def is_pe(self) -> bool:
        """Check if the file is a PE binary."""
        try:
            with open(self.binary_path, "rb") as f:
                return seek_to_pe_header(f) is not None
        except Exception:
            return False

    def get_checksum_offset(self) -> int | None:
        """
        Get the offset of the PE checksum in the file.

        Note: The checksum offset is at the same position (64 bytes from optional header start)
        for both PE32 and PE32+ formats.

        Returns:
            Offset of checksum field or None
        """
        return get_checksum_offset(self.binary_path)

    def fix_checksum(self) -> bool:
        """Recalculate and fix PE checksum."""
        return repair_fix_checksum(self)

    def _calculate_pe_checksum(self) -> int:
        """
        Calculate PE checksum using Microsoft's algorithm.

        Returns:
            Checksum value
        """
        return calculate_pe_checksum(self.binary_path)

    def _calculate_checksum(self) -> int:
        """Simple checksum (legacy)."""
        return calculate_simple_checksum(self.binary_path)

    def get_sections(self) -> list[dict[str, Any]]:
        """
        Get PE sections.

        Returns:
            List of section dicts
        """
        if self._sections_cache is not None:
            return self._sections_cache

        logger.debug("Getting PE sections")
        binary = self._parse_lief()
        if binary is not None:
            sections = [
                {
                    "name": section.name,
                    "virtual_address": section.virtual_address,
                    "virtual_size": section.virtual_size,
                    "raw_size": section.size,
                    "offset": section.offset,
                    "characteristics": section.characteristics,
                }
                for section in binary.sections
            ]
        else:
            sections = self._get_sections_fallback()

        self._sections_cache = sections
        return sections

    def _get_sections_fallback(self) -> list[dict[str, Any]]:
        """Parse PE sections without lief by walking the section header table."""
        return get_sections_fallback(self.binary_path)

    def get_imports(self) -> list[dict[str, Any]]:
        """Get PE imports."""
        binary = self._parse_lief()
        if binary is None:
            return []
        return project_imports(binary)

    def get_fixed_x86_virtual_protect_iat(self) -> tuple[int, int, int] | None:
        """Return image base, image size, and VirtualProtect IAT VA for fixed PE32 executables."""
        binary = self._parse_lief()
        if binary is None:
            return None

        try:
            image_base = int(binary.optional_header.imagebase)
            image_size = int(binary.optional_header.sizeof_image)
            characteristics = int(binary.header.characteristics)
            dll_characteristics = int(binary.optional_header.dll_characteristics)
            if (
                int(binary.header.machine) != 0x14C  # noqa: PLR2004  # IMAGE_FILE_MACHINE_I386
                or int(binary.optional_header.magic) != 0x10B  # noqa: PLR2004  # PE32
                or characteristics & 0x2000  # IMAGE_FILE_DLL
                or not characteristics & 0x0001  # IMAGE_FILE_RELOCS_STRIPPED
                or dll_characteristics & 0x0040  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
                or bool(binary.has_relocations)
                or image_base <= 0
                or image_base % 0x10000
                or image_base + image_size > 1 << 32
            ):
                return None

            for imported_library in binary.imports:
                if imported_library.name.lower() != "kernel32.dll":
                    continue
                for imported_function in imported_library.entries:
                    if imported_function.name != "VirtualProtect":
                        continue
                    iat_rva = int(imported_function.iat_address)
                    if not (0 < iat_rva <= image_size - 4):
                        return None
                    return image_base, image_size, image_base + iat_rva
        except (AttributeError, TypeError, ValueError, OverflowError):
            return None
        return None

    def get_fixed_armnt_virtual_protect_iat(self) -> tuple[int, int, int] | None:
        """Return image base, image size, and VirtualProtect IAT VA for fixed PE ARMNT images."""
        binary = self._parse_lief()
        if binary is None:
            return None

        try:
            image_base = int(binary.optional_header.imagebase)
            image_size = int(binary.optional_header.sizeof_image)
            characteristics = int(binary.header.characteristics)
            dll_characteristics = int(binary.optional_header.dll_characteristics)
            if (
                int(binary.header.machine) != 0x1C4  # noqa: PLR2004  # IMAGE_FILE_MACHINE_ARMNT
                or int(binary.optional_header.magic) != 0x10B  # noqa: PLR2004  # PE32
                or characteristics & 0x2000  # IMAGE_FILE_DLL
                or not characteristics & 0x0001  # IMAGE_FILE_RELOCS_STRIPPED
                or dll_characteristics & 0x0040  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
                or bool(binary.has_relocations)
                or image_base <= 0
                or image_base % 0x10000
                or image_base + image_size > 1 << 32
            ):
                return None

            for imported_library in binary.imports:
                if imported_library.name.lower() != "kernel32.dll":
                    continue
                for imported_function in imported_library.entries:
                    if imported_function.name != "VirtualProtect":
                        continue
                    iat_rva = int(imported_function.iat_address)
                    if not (0 < iat_rva <= image_size - 4):
                        return None
                    return image_base, image_size, image_base + iat_rva
        except (AttributeError, TypeError, ValueError, OverflowError):
            return None
        return None

    def get_fixed_x64_virtual_protect_iat(self) -> tuple[int, int, int] | None:
        """Return image base, image size, and VirtualProtect IAT VA for fixed PE32+ executables."""
        binary = self._parse_lief()
        if binary is None:
            return None

        try:
            image_base = int(binary.optional_header.imagebase)
            image_size = int(binary.optional_header.sizeof_image)
            characteristics = int(binary.header.characteristics)
            dll_characteristics = int(binary.optional_header.dll_characteristics)
            if (
                int(binary.header.machine) != 0x8664  # noqa: PLR2004  # IMAGE_FILE_MACHINE_AMD64
                or int(binary.optional_header.magic) != 0x20B  # noqa: PLR2004  # PE32+
                or characteristics & 0x2000  # IMAGE_FILE_DLL
                or not characteristics & 0x0001  # IMAGE_FILE_RELOCS_STRIPPED
                or dll_characteristics & 0x0040  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
                or bool(binary.has_relocations)
                or image_base <= 0
                or image_base % 0x10000
                or image_base + image_size > 1 << 64
                or image_size < _PE32_PLUS_POINTER_SIZE
            ):
                return None

            for imported_library in binary.imports:
                if imported_library.name.lower() != "kernel32.dll":
                    continue
                for imported_function in imported_library.entries:
                    if imported_function.name != "VirtualProtect":
                        continue
                    iat_rva = int(imported_function.iat_address)
                    if not (0 < iat_rva <= image_size - _PE32_PLUS_POINTER_SIZE):
                        return None
                    return image_base, image_size, image_base + iat_rva
        except (AttributeError, TypeError, ValueError, OverflowError):
            return None
        return None

    def get_arm64_self_modifying_code_imports(self) -> tuple[int, int, int, int] | None:
        """Return PE32+ ARM64 image bounds and verified protection/cache IAT VAs."""
        binary = self._parse_lief()
        if binary is None:
            return None

        try:
            image_base = int(binary.optional_header.imagebase)
            image_size = int(binary.optional_header.sizeof_image)
            if (
                int(binary.header.machine) != 0xAA64  # noqa: PLR2004  # IMAGE_FILE_MACHINE_ARM64
                or int(binary.optional_header.magic) != 0x20B  # noqa: PLR2004  # PE32+
                or int(binary.header.characteristics) & 0x2000  # IMAGE_FILE_DLL
                or not int(binary.header.characteristics) & 0x0002  # IMAGE_FILE_EXECUTABLE_IMAGE
                or image_base <= 0
                or image_base % 0x10000
                or image_base + image_size > 1 << 64
                or image_size < _PE32_PLUS_POINTER_SIZE
            ):
                return None

            iat_vas: dict[str, int] = {}
            for library in binary.imports:
                if library.name.lower() != "kernel32.dll":
                    continue
                for entry in library.entries:
                    if entry.name in {"VirtualProtect", "FlushInstructionCache"}:
                        iat_rva = int(entry.iat_address)
                        if not (0 < iat_rva <= image_size - 8):
                            return None
                        iat_vas[entry.name] = image_base + iat_rva
            if set(iat_vas) != {"VirtualProtect", "FlushInstructionCache"}:
                return None
            return image_base, image_size, iat_vas["VirtualProtect"], iat_vas["FlushInstructionCache"]
        except (AttributeError, TypeError, ValueError, OverflowError):
            return None

    def get_exports(self) -> list[dict[str, Any]]:
        """Get PE exports."""
        binary = self._parse_lief()
        if binary is None:
            return []
        return project_exports(binary)

    def get_relocations(self) -> list[dict[str, Any]]:
        """
        Get PE relocation entries.

        Returns:
            List of relocation dict entries
        """
        binary = self._parse_lief()
        if binary is None:
            return []
        return project_relocations(binary)

    def validate_integrity(self) -> tuple[bool, list[str]]:
        """Validate PE integrity after mutation."""
        return repair_validate_integrity(self)

    def _get_stored_checksum(self) -> int:
        """Get the stored checksum from the PE header."""
        return repair_get_stored_checksum(self)

    def repair_integrity(self) -> tuple[bool, list[str]]:
        """Repair PE integrity after mutation."""
        return repair_repair_integrity(self)

    def validate(self) -> bool:
        """Validate PE structure."""
        if not self.is_pe():
            return False
        if lief is None:
            return True
        return self._parse_lief() is not None

    def add_section(self, name: str, size: int, characteristics: int = 0x60000020) -> int | None:
        """
        Add a new section to PE.

        Args:
            name: Section name (max 8 chars)
            size: Section size
            characteristics: Section flags

        Returns:
            Virtual address of new section, or None
        """
        if lief is None:
            logger.error("lief required for PE section creation")
            return None

        try:
            parsed = lief.parse(str(self.binary_path))
            if parsed is None or not isinstance(parsed, lief.PE.Binary):
                logger.error("Failed to parse PE binary with lief")
                return None

            section = lief.PE.Section(name[:8])
            # lief's Section.content setter is typed memoryview[int] and at
            # runtime accepts a Sequence[int] (list/memoryview/bytearray —
            # but not raw bytes). memoryview(bytes(size)) is both: a
            # zero-filled buffer of `size` bytes that satisfies the type.
            section.content = memoryview(bytes(size))
            section.characteristics = characteristics
            section.virtual_size = size

            parsed.add_section(section)
            parsed.write(str(self.binary_path))

            added = parsed.get_section(name[:8])
            if added is None:
                logger.error(f"PE section '{name}' not found after adding")
                return None

            vaddr: int = added.virtual_address
            logger.info(f"Added PE section '{name}' ({size} bytes) at vaddr 0x{vaddr:x}")
            return vaddr

        except Exception as e:
            logger.error(f"Failed to add PE section '{name}': {e}")
            return None

    def refresh_headers(self) -> bool:
        """Refresh PE headers after mutation."""
        return repair_refresh_headers(self)

    def fix_imports(self) -> tuple[bool, list[str]]:
        """Fix import table after mutation."""
        return repair_fix_imports(self)

    def fix_exports(self) -> tuple[bool, list[str]]:
        """Fix export table after mutation."""
        return repair_fix_exports(self)

    def fix_resources(self) -> tuple[bool, list[str]]:
        """Fix resource section after mutation."""
        return repair_fix_resources(self)

    def full_repair(self) -> tuple[bool, list[str]]:
        """Full PE repair after mutation."""
        return repair_full_repair(self)
