"""
Mach-O format specific handling (macOS/iOS).
"""

import importlib
import logging
import struct
from pathlib import Path
from typing import Any

from r2morph.adapters.process import ProcessError, run_process
from r2morph.platform.macho_arch import MACHO_MAGICS_64, MAGIC_SIZE_BYTES, resolve_macho_arch
from r2morph.platform.macho_handler_repair import (
    fix_bind_symbols as repair_fix_bind_symbols,
)
from r2morph.platform.macho_handler_repair import (
    fix_load_commands as repair_fix_load_commands,
)
from r2morph.platform.macho_handler_repair import (
    fix_segment_permissions as repair_fix_segment_permissions,
)
from r2morph.platform.macho_handler_repair import (
    full_repair as repair_full_repair,
)
from r2morph.platform.macho_handler_repair import (
    repair_integrity as repair_repair_integrity,
)
from r2morph.platform.macho_handler_repair import (
    validate_integrity as repair_validate_integrity,
)

logger = logging.getLogger(__name__)

try:
    lief: Any = importlib.import_module("lief")
except ImportError:
    lief = None

LIEF_AVAILABLE = lief is not None

# Load-command type -> human-readable name (the subset the fallback parser
# reports; unknown commands are rendered as their hex value).
_MACHO_LOAD_COMMAND_NAMES = {
    0x1: "LC_SEGMENT",
    0x2: "LC_SYMTAB",
    0xB: "LC_DYSYMTAB",
    0x19: "LC_SEGMENT_64",
    0x1B: "LC_UUID",
    0x1D: "LC_CODE_SIGNATURE",
    0x21: "LC_DYLD_INFO_ONLY",
    0x2A: "LC_SOURCE_VERSION",
    0x32: "LC_BUILD_VERSION",
}

# LC_SEGMENT command type (32-bit) and LC_SEGMENT_64 (64-bit).
_LC_SEGMENT = 0x1
_LC_SEGMENT_64 = 0x19
_LOAD_COMMAND_HEADER_SIZE_BYTES = 8
_MAX_LOAD_COMMAND_SIZE_BYTES = 0x100000
_MACH_HEADER_32_SIZE_BYTES = 28
_MACH_HEADER_64_SIZE_BYTES = 32
_SEGMENT_COMMAND_32_SIZE_BYTES = 56
_SEGMENT_COMMAND_64_SIZE_BYTES = 72
_SECTION_32_SIZE_BYTES = 68
_SECTION_64_SIZE_BYTES = 80


class MachOHandler:
    """
    Handles Mach-O specific operations.

    - Load commands
    - Code signing
    - Fat binary handling
    """

    def __init__(self, binary_path: Path):
        """
        Initialize Mach-O handler.

        Args:
            binary_path: Path to Mach-O file
        """
        self.binary_path = binary_path

    def _parse_lief(self) -> Any:
        if lief is None:
            return None
        try:
            return lief.parse(str(self.binary_path))
        except Exception as e:
            logger.error(f"Failed to parse Mach-O with LIEF: {e}")
            return None

    def _parse_macho_basic(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """
        Minimal Mach-O parser fallback when LIEF is unavailable.

        Returns:
            (load_commands, segments)
        """
        try:
            file_size = self.binary_path.stat().st_size
            with open(self.binary_path, "rb") as f:
                arch = resolve_macho_arch(f, file_size)
                if arch is None:
                    return [], []
                endian, offset, magic = arch

                is_64 = magic in MACHO_MAGICS_64
                header_size = _MACH_HEADER_64_SIZE_BYTES if is_64 else _MACH_HEADER_32_SIZE_BYTES
                f.seek(offset + MAGIC_SIZE_BYTES)
                header = f.read(header_size - MAGIC_SIZE_BYTES)
                if len(header) != header_size - MAGIC_SIZE_BYTES:
                    return [], []
                # Only ncmds is needed; it is the 4th u32 of the mach_header and
                # sits at the same offset in the 32- and 64-bit layouts.
                ncmds = struct.unpack(endian + "I", header[12:16])[0]
                sizeofcmds = struct.unpack(endian + "I", header[16:20])[0]
                commands_start = offset + header_size
                commands_end = commands_start + sizeofcmds
                if commands_end > file_size:
                    return [], []

                commands: list[dict[str, Any]] = []
                segments: list[dict[str, Any]] = []
                f.seek(commands_start)

                for _ in range(ncmds):
                    command_start = f.tell()
                    if command_start + _LOAD_COMMAND_HEADER_SIZE_BYTES > commands_end:
                        break
                    cmd_header = f.read(_LOAD_COMMAND_HEADER_SIZE_BYTES)
                    if len(cmd_header) != _LOAD_COMMAND_HEADER_SIZE_BYTES:
                        break
                    cmd, cmdsize = struct.unpack(endian + "II", cmd_header)
                    command_end = command_start + cmdsize
                    if (
                        cmdsize < _LOAD_COMMAND_HEADER_SIZE_BYTES
                        or cmdsize % 4
                        or command_end > commands_end
                        or command_end > file_size
                    ):
                        break
                    if cmdsize > _MAX_LOAD_COMMAND_SIZE_BYTES:
                        logger.warning(f"Unusually large cmdsize: {cmdsize}, skipping")
                        f.seek(command_end)
                        continue
                    command_data = cmd_header + f.read(cmdsize - _LOAD_COMMAND_HEADER_SIZE_BYTES)
                    if len(command_data) != cmdsize:
                        break
                    commands.append({"command": _MACHO_LOAD_COMMAND_NAMES.get(cmd, f"0x{cmd:08x}")})

                    if cmd not in (_LC_SEGMENT, _LC_SEGMENT_64):
                        f.seek(command_end)
                        continue

                    segment = self._parse_macho_segment(command_data, cmd, endian)
                    if segment is None:
                        f.seek(command_end)
                        continue
                    segments.append(segment)
                    f.seek(command_end)

                return commands, segments
        except Exception as e:
            logger.error(f"Failed to parse Mach-O fallback: {e}")
            return [], []

    @staticmethod
    def _parse_macho_segment(seg_data: bytes, cmd: int, endian: str) -> dict[str, Any] | None:
        """Parse a complete, bounded LC_SEGMENT / LC_SEGMENT_64 command.

        The two layouts share the same nine fields; LC_SEGMENT_64 widens
        vmaddr/vmsize/fileoff/filesize from 4 to 8 bytes.
        """
        is_64 = cmd == _LC_SEGMENT_64
        segment_size = _SEGMENT_COMMAND_64_SIZE_BYTES if is_64 else _SEGMENT_COMMAND_32_SIZE_BYTES
        section_size = _SECTION_64_SIZE_BYTES if is_64 else _SECTION_32_SIZE_BYTES
        if len(seg_data) < segment_size:
            return None
        fmt = endian + ("II16sQQQQIIII" if is_64 else "II16sIIIIIIII")
        (
            _command,
            cmdsize,
            segname,
            vmaddr,
            vmsize,
            fileoff,
            filesize,
            _maxprot,
            _initprot,
            nsects,
            _flags,
        ) = struct.unpack(fmt, seg_data[:segment_size])
        if _command != cmd or cmdsize != len(seg_data) or cmdsize != segment_size + nsects * section_size:
            return None
        sections = [
            MachOHandler._parse_macho_section(
                seg_data[segment_size + index * section_size : segment_size + (index + 1) * section_size],
                cmd,
                endian,
                segname,
            )
            for index in range(nsects)
        ]
        return {
            "name": segname.split(b"\x00", 1)[0].decode("ascii", errors="ignore"),
            "virtual_address": vmaddr,
            "virtual_size": vmsize,
            "file_offset": fileoff,
            "file_size": filesize,
            "_sections": sections,
        }

    @staticmethod
    def _parse_macho_section(section_data: bytes, cmd: int, endian: str, segment_name: bytes) -> dict[str, Any]:
        """Parse one section_32/section_64 entry from a bounded segment command."""
        is_64 = cmd == _LC_SEGMENT_64
        section_format = endian + ("16s16sQQIIIIIIII" if is_64 else "16s16sIIIIIIIII")
        (
            section_name,
            _section_segment_name,
            address,
            size,
            file_offset,
            _align,
            _reloff,
            _nreloc,
            flags,
            _reserved1,
            *_reserved,
        ) = struct.unpack(section_format, section_data)
        return {
            "name": section_name.split(b"\x00", 1)[0].decode("ascii", errors="ignore"),
            "segment": segment_name.split(b"\x00", 1)[0].decode("ascii", errors="ignore"),
            "virtual_address": address,
            "virtual_size": size,
            "file_offset": file_offset,
            "file_size": size,
            "flags": flags,
        }

    def _iter_macho_binaries(self, binary: Any) -> list[Any]:
        if lief is None or binary is None:
            return []
        if isinstance(binary, lief.MachO.Binary):
            return [binary]
        if isinstance(binary, lief.MachO.FatBinary):
            try:
                it: Any = binary.it_binaries
                return list(it)
            except Exception:
                return []
        return []

    def is_macho(self) -> bool:
        """Check if the binary is a Mach-O (fat or thin)."""
        if lief is not None:
            binary = self._parse_lief()
            return isinstance(binary, (lief.MachO.Binary, lief.MachO.FatBinary))

        try:
            with open(self.binary_path, "rb") as f:
                magic = f.read(4)
                return magic in [
                    b"\xfe\xed\xfa\xce",  # MH_MAGIC
                    b"\xce\xfa\xed\xfe",  # MH_CIGAM
                    b"\xfe\xed\xfa\xcf",  # MH_MAGIC_64
                    b"\xcf\xfa\xed\xfe",  # MH_CIGAM_64
                    b"\xca\xfe\xba\xbe",  # FAT_MAGIC
                    b"\xbe\xba\xfe\xca",  # FAT_CIGAM
                ]
        except Exception:
            return False

    def get_load_commands(self) -> list[dict[str, Any]]:
        """
        Get Mach-O load commands.

        Returns:
            List of load command dicts
        """
        logger.debug("Getting Mach-O load commands")
        if lief is None:
            commands, _segments = self._parse_macho_basic()
            return commands

        binary = self._parse_lief()
        lief_commands: list[dict[Any, Any]] = []
        for macho in self._iter_macho_binaries(binary):
            for cmd in getattr(macho, "commands", []):
                name = getattr(cmd, "command", None)
                if name is not None and hasattr(name, "name"):
                    name = name.name
                lief_commands.append({"command": str(name)})
        return lief_commands

    def get_segments(self) -> list[dict[str, Any]]:
        """Get Mach-O segments."""
        if lief is None:
            _commands, segments = self._parse_macho_basic()
            return [{key: value for key, value in segment.items() if key != "_sections"} for segment in segments]

        binary = self._parse_lief()
        lief_segments: list[dict[Any, Any]] = []
        for macho in self._iter_macho_binaries(binary):
            for seg in getattr(macho, "segments", []):
                lief_segments.append(
                    {
                        "name": seg.name,
                        "virtual_address": getattr(seg, "virtual_address", 0),
                        "virtual_size": getattr(seg, "virtual_size", 0),
                        "file_offset": getattr(seg, "file_offset", 0),
                        "file_size": getattr(seg, "file_size", 0),
                    }
                )
        return lief_segments

    def validate(self) -> bool:
        """Validate Mach-O structure."""
        if not self.is_macho():
            return False
        if lief is None:
            return True
        binary = self._parse_lief()
        if binary is None:
            return False
        if isinstance(binary, lief.MachO.Binary):
            return True
        if isinstance(binary, lief.MachO.FatBinary):
            return len(self._iter_macho_binaries(binary)) > 0
        return False

    def _relocations_in_segments(self, binary: Any) -> bool:
        try:
            segments = list(getattr(binary, "segments", []))
            if not segments:
                return True
            for reloc in getattr(binary, "relocations", []):
                address = getattr(reloc, "address", None)
                if address is None:
                    continue
                in_segment = False
                for seg in segments:
                    vaddr = getattr(seg, "virtual_address", 0)
                    vsize = getattr(seg, "virtual_size", 0)
                    if vaddr <= address < vaddr + vsize:
                        in_segment = True
                        break
                if not in_segment:
                    return False
            return True
        except Exception:
            return False

    def validate_integrity(self) -> tuple[bool, str]:
        """Validate Mach-O layout integrity (load commands, offsets, and sizes)."""
        return repair_validate_integrity(self)

    def repair_integrity(
        self,
        entitlements: Path | None = None,
        hardened: bool = False,
        timestamp: bool = False,
        system_name: str | None = None,
    ) -> bool:
        """Best-effort repair of Mach-O integrity post-mutation."""
        return repair_repair_integrity(
            self,
            entitlements=entitlements,
            hardened=hardened,
            timestamp=timestamp,
            system_name=system_name,
        )

    def is_fat_binary(self) -> bool:
        """
        Check if binary is a fat (universal) binary.

        Returns:
            True if fat binary
        """
        try:
            with open(self.binary_path, "rb") as f:
                magic = f.read(4)

                return magic in [
                    b"\xca\xfe\xba\xbe",
                    b"\xbe\xba\xfe\xca",
                ]

        except Exception:
            return False

    def extract_architecture(self, arch: str, output_path: Path) -> bool:
        """
        Extract specific architecture from fat binary.

        Args:
            arch: Architecture (e.g., 'arm64', 'x86_64')
            output_path: Output path for thin binary

        Returns:
            True if successful
        """
        logger.info(f"Extracting {arch} from fat binary")

        try:
            result = run_process(["lipo", self.binary_path, "-thin", arch, "-output", output_path], timeout=30)

            return result.returncode == 0

        except ProcessError as e:
            logger.error(f"Failed to extract architecture: {e}")
            return False

    def create_fat_binary(self, thin_binaries: list[Path], output_path: Path) -> bool:
        """
        Create fat binary from multiple thin binaries.

        Args:
            thin_binaries: List of thin binary paths
            output_path: Output fat binary path

        Returns:
            True if successful
        """
        logger.info(f"Creating fat binary from {len(thin_binaries)} architectures")

        try:
            cmd: list[str | Path] = ["lipo", "-create", *thin_binaries, "-output", output_path]

            result = run_process(cmd, timeout=30)

            return result.returncode == 0

        except ProcessError as e:
            logger.error(f"Failed to create fat binary: {e}")
            return False

    def get_sections(self) -> list[dict[str, Any]]:
        """
        Get Mach-O sections from all segments.

        Returns:
            List of section dictionaries
        """
        binary = self._parse_lief()
        sections: list[dict[str, Any]] = []

        for macho in self._iter_macho_binaries(binary):
            for seg in getattr(macho, "segments", []):
                for sec in getattr(seg, "sections", []):
                    sections.append(
                        {
                            "name": getattr(sec, "name", ""),
                            "segment": getattr(seg, "name", ""),
                            "virtual_address": getattr(sec, "virtual_address", 0),
                            "virtual_size": getattr(sec, "size", 0),
                            "file_offset": getattr(sec, "offset", 0),
                            "file_size": getattr(sec, "size", 0),
                            "flags": getattr(sec, "flags", 0),
                        }
                    )

        if not sections:
            _commands, segments = self._parse_macho_basic()
            for seg in segments:
                sections.extend(seg.get("_sections", []))

        return sections

    def fix_load_commands(self) -> tuple[bool, list[str]]:
        """Fix Mach-O load commands after mutation."""
        return repair_fix_load_commands(self)

    def fix_bind_symbols(self) -> tuple[bool, list[str]]:
        """Fix bind symbol information after mutation."""
        return repair_fix_bind_symbols(self)

    def fix_segment_permissions(self) -> tuple[bool, list[str]]:
        """Fix segment permissions after mutation."""
        return repair_fix_segment_permissions(self)

    def full_repair(self, entitlements: Path | None = None) -> tuple[bool, list[str]]:
        """Full Mach-O repair after mutation."""
        return repair_full_repair(self, entitlements=entitlements)
