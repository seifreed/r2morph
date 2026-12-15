"""Redirect supported direct import calls through existing executable caves.

The import table and its symbol names remain unchanged. This pass does not
allocate new sections or conceal imported API identities.
"""

from __future__ import annotations

import logging
import struct
from itertools import pairwise
from pathlib import Path
from typing import Any

import r2morph.core.randomness as random
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.platform.macho_handler import MachOHandler
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.relocations.cave_finder import CaveFinder, CodeCave

logger = logging.getLogger(__name__)

_X86_CALL_OPCODE = 0xE8
_X86_RELATIVE_JUMP_OPCODE = 0xE9
_X86_NOP_OPCODE = 0x90
_RELATIVE_JUMP_SIZE_BYTES = 5
_RELATIVE_CALL_SIZE_BYTES = 5
_SIGNED_32_MIN = -(1 << 31)
_SIGNED_32_MAX = (1 << 31) - 1
_MIN_EXECUTABLE_CAVE_SIZE_BYTES = 8
_X86_64_BITS = 64
_X86_32_BITS = 32
_PE_ARM64_MACHINE = 0xAA64
_PE_ARMNT_MACHINE = 0x1C4
_ARMNT_BITS = 16
_ARMNT_INSTRUCTION_SIZE_BYTES = 2
_ARMNT_BL_FIRST_MASK = 0xF800
_ARMNT_BL_FIRST = 0xF000
_ARMNT_BL_SECOND_MASK = 0xD000
_ARMNT_BL_SECOND = 0xD000
_ARMNT_BW_SECOND = 0x9000
_ARMNT_B_MASK = 0xF800
_ARMNT_B_OPCODE = 0xE000
_ARMNT_NOP = b"\x00\xbf"
_ARMNT_RETURN = b"\x70\x47"
_ARMNT_MIN_CAVE_SIZE_BYTES = 4
_ARMNT_MAX_CAVE_SIZE_BYTES = 512
_ARMNT_IMPORT_THUNK_INSTRUCTION_COUNT = 3
_ARM64_INSTRUCTION_SIZE_BYTES = 4
_ARM64_BRANCH_MASK = 0xFC000000
_ARM64_B_OPCODE = 0x14000000
_ARM64_BL_OPCODE = 0x94000000
_ARM64_BRANCH_IMMEDIATE_MIN = -(1 << 25)
_ARM64_BRANCH_IMMEDIATE_MAX = (1 << 25) - 1
_ARM64_BITS = 64
_ELF_ET_EXEC = 2
_ELF_PT_LOAD = 1
_ELF_PF_X = 1
_ELF_PF_W = 2
_ELF_AARCH64_MACHINE = 183
_ELF_ARM_MACHINE = 40
_ELF_ARM_JUMP_SLOT = 22
_ELF32_HEADER_SIZE_BYTES = 52
_ELF32_PROGRAM_HEADER_SIZE_BYTES = 32
_ELF64_HEADER_SIZE_BYTES = 64
_ELF_E_TYPE_MACHINE_HEADER_SIZE_BYTES = 20
_ELF64_PROGRAM_HEADER_SIZE_BYTES = 56
_ELF64_JUMP_SLOT = 1026
_ARM64_IMPORT_THUNK_INSTRUCTION_COUNT = 3
_MIN_ARM64_GUARDED_CAVE_SIZE_BYTES = 3 * _ARM64_INSTRUCTION_SIZE_BYTES
_MAX_ELF_ARM64_CAVE_SIZE_BYTES = 256
_ARM64_NOP = bytes.fromhex("1f2003d5")
_ARM32_INSTRUCTION_SIZE_BYTES = 4
_ARM32_BITS = 32
_ARM32_BRANCH_MASK = 0x0F000000
_ARM32_B_OPCODE = 0x0A000000
_ARM32_BL_OPCODE = 0x0B000000
_ARM32_BRANCH_IMMEDIATE_MIN = -(1 << 23)
_ARM32_BRANCH_IMMEDIATE_MAX = (1 << 23) - 1
_ARM32_NOP = bytes.fromhex("00f020e3")
_ARM32_CONDITION_MASK = 0xF0000000
_ARM32_CONDITION_AL = 0xE0000000
_ARM32_MAX_CAVE_SIZE_BYTES = 256
_MACHO_HEADER_SIZE_BYTES = 16
_MACHO_EXECUTE_FILETYPE = 2
_MACHO_ARM_CPU_TYPE = 12
_MACHO_ARMV7_CPU_SUBTYPE = 9
_MACHO_I386_CPU_TYPE = 7
_MACHO_I386_CPU_SUBTYPE = 3


class ImportTableObfuscationPass(MutationPass):
    """
    Redirect supported direct calls through target-specific cave stubs.

    Import table entries and names are retained; indirect-call resolution and
    import identity concealment are not implemented.

    Config options:
        - probability: Probability of obfuscating an import (default: 0.5)
        - max_imports: Maximum imports to obfuscate (default: 50)
        - create_new_section: Legacy option; new sections are not created
        - section_name: Legacy option; existing executable caves are used
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="ImportTableObfuscation", config=config)
        self.probability = self.config.get("probability", 0.5)
        self.max_imports = self.config.get("max_imports", 50)
        self.create_new_section = self.config.get("create_new_section", True)
        self.section_name = self.config.get("section_name", ".jmtab")
        self.set_support(
            formats=("ELF", "PE", "Mach-O"),
            architectures=("x86_64", "x86", "arm", "arm64"),
            validators=("structural",),
            stability="stable",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("ELF", "arm"),
                ("ELF", "arm64"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("PE", "arm"),
                ("PE", "arm64"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "x86"),
                ("Mach-O", "arm"),
                ("Mach-O", "arm64"),
            ),
            notes=(
                "redirects supported direct calls through existing executable caves",
                "does not remove import table entries or symbol names",
                "does not allocate new sections or provide hash-based resolution",
                "PE ARMNT Thumb support is limited to direct BL calls and guarded .text NOP caves",
                "ELF ARM32 support is limited to direct A32 BL calls, R_ARM_JUMP_SLOT imports, "
                "and guarded .text NOP caves",
            ),
        )

    def _get_binary_format(self, binary: Any) -> str:
        """Detect binary format (ELF, PE, etc.)."""
        candidates: list[object] = []
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, RuntimeError, TypeError):
            arch_info = {}
        if isinstance(arch_info, dict):
            candidates.extend(arch_info.get(key) for key in ("format", "type", "machine"))

        info = getattr(binary, "info", {})
        if isinstance(info, dict):
            core_info = info.get("core")
            bin_info = info.get("bin")
            if isinstance(core_info, dict):
                candidates.append(core_info.get("format"))
            if isinstance(bin_info, dict):
                candidates.extend(bin_info.get(key) for key in ("class", "bintype", "type"))

        for candidate in candidates:
            value = str(candidate or "").upper()
            if "ELF" in value:
                return "ELF"
            if "PE" in value or "COFF" in value:
                return "PE"
            if "MACH" in value:
                return "Mach-O"
        return ""

    def _get_imports(self, binary: Any, binary_format: str) -> list[dict[str, Any]]:
        """Get imports based on binary format."""
        if binary_format == "ELF":
            return self._get_imports_elf(binary)
        elif binary_format == "PE":
            return self._get_imports_pe(binary)
        elif binary_format == "Mach-O":
            return self._get_imports_macho(binary)
        return []

    @staticmethod
    def _is_x86_64_macho(binary: Any) -> bool:
        """Return whether the selected Mach-O slice is x86-64."""
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, RuntimeError, TypeError):
            return False
        if not isinstance(arch_info, dict):
            return False
        arch = str(arch_info.get("arch", "")).lower()
        machine = str(arch_info.get("machine", "")).lower()
        bits = arch_info.get("bits")
        return bits == _X86_64_BITS and (arch in {"x86", "x86_64", "amd64"} or "x86 64" in machine)

    @staticmethod
    def _is_x86_macho(binary: Any) -> bool:
        """Return whether the selected Mach-O slice is little-endian i386."""
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, RuntimeError, TypeError):
            return False
        if not isinstance(arch_info, dict):
            return False
        return (
            str(arch_info.get("arch", "")).lower() == "x86"
            and arch_info.get("bits") == _X86_32_BITS
            and str(arch_info.get("machine", "")).lower() == "386"
            and str(arch_info.get("endian", "")).lower() in {"little", "le"}
        )

    @classmethod
    def _is_x86_macho_executable(cls, binary: Any) -> bool:
        """Require an exact 32-bit little-endian MH_EXECUTE i386 Mach-O header."""
        if not cls._is_x86_macho(binary):
            return False
        try:
            with Path(binary.path).open("rb") as stream:
                header = stream.read(_MACHO_HEADER_SIZE_BYTES)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return (
            len(header) == _MACHO_HEADER_SIZE_BYTES
            and header[:4] == bytes.fromhex("cefaedfe")
            and int.from_bytes(header[4:8], "little", signed=True) == _MACHO_I386_CPU_TYPE
            and int.from_bytes(header[8:12], "little", signed=True) & 0x00FFFFFF == _MACHO_I386_CPU_SUBTYPE
            and int.from_bytes(header[12:16], "little") == _MACHO_EXECUTE_FILETYPE
        )

    @staticmethod
    def _x86_relative_branch_target(address: int, instruction: bytes | bytearray) -> int | None:
        """Decode an x86 near JMP/CALL target when its complete rel32 is present."""
        if len(instruction) != _RELATIVE_CALL_SIZE_BYTES or instruction[0] not in {
            _X86_CALL_OPCODE,
            _X86_RELATIVE_JUMP_OPCODE,
        }:
            return None
        displacement = int.from_bytes(instruction[1:], "little", signed=True)
        return address + _RELATIVE_CALL_SIZE_BYTES + displacement

    @staticmethod
    def _has_incoming_reference(binary: Any, address: int) -> bool | None:
        """Return whether an address has xrefs; None means the answer is unavailable."""
        command_json = getattr(getattr(binary, "r2", None), "cmdj", None)
        if not callable(command_json):
            return None
        try:
            references = command_json(f"axtj @ 0x{address:x}")
        except Exception:
            return None
        return bool(references) if isinstance(references, list) else None

    @classmethod
    def _has_incoming_references(cls, binary: Any, start: int, end: int, step: int) -> bool | None:
        """Check every instruction boundary in a range; unknown metadata is not clear."""
        if step <= 0 or start >= end or (end - start) % step:
            return None
        for address in range(start, end, step):
            referenced = cls._has_incoming_reference(binary, address)
            if referenced is None:
                return None
            if referenced:
                return True
        return False

    @staticmethod
    def _executable_macho_text_sections(
        binary: Any, *, clamp_to_virtual_size: bool = False
    ) -> list[tuple[str, int, bytes]]:
        """Return readable executable ``__text`` sections with validated bounds."""
        try:
            sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return []
        if not isinstance(sections, list):
            return []

        result: list[tuple[str, int, bytes]] = []
        for section in sections:
            if not isinstance(section, dict):
                continue
            try:
                name = str(section.get("name", ""))
                address = int(section.get("vaddr", 0))
                raw_section_size = section.get("size", section.get("vsize", 0))
                if raw_section_size is None:
                    continue
                section_size = int(raw_section_size)
                virtual_size = int(section.get("vsize", section_size))
                permissions = str(section.get("perm", "")).lower()
            except (TypeError, ValueError):
                continue
            size = min(section_size, virtual_size) if clamp_to_virtual_size else section_size
            if address < 0 or size <= 0 or "__text" not in name.lower() or "x" not in permissions:
                continue
            try:
                data = binary.read_bytes(address, size)
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                continue
            if isinstance(data, (bytes, bytearray)) and len(data) == size:
                result.append((name, address, bytes(data)))
        return result

    @staticmethod
    def _macho_disassembly(binary: Any, command: str) -> list[dict[str, Any]] | None:
        """Return decoded instructions only when radare2 produced a valid JSON list."""
        try:
            instructions = binary.r2.cmdj(command) or []
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(instructions, list) or not all(isinstance(item, dict) for item in instructions):
            return None
        return instructions

    def _find_x86_macho_caves(self, binary: Any) -> list[CodeCave]:
        """Find only guarded, unreferenced NOP runs in executable i386 Mach-O text."""
        caves: list[CodeCave] = []
        for name, address, data in self._executable_macho_text_sections(binary, clamp_to_virtual_size=True):
            size = len(data)
            offset = 0
            while offset < size:
                if data[offset] != _X86_NOP_OPCODE:
                    offset += 1
                    continue
                run_start = offset
                while offset < size and data[offset] == _X86_NOP_OPCODE:
                    offset += 1
                run_size = offset - run_start
                if run_size < _MIN_EXECUTABLE_CAVE_SIZE_BYTES:
                    continue
                cave_address = address + run_start
                guard_address = cave_address - _RELATIVE_CALL_SIZE_BYTES
                if guard_address < 0:
                    continue
                try:
                    guard = binary.read_bytes(guard_address, _RELATIVE_CALL_SIZE_BYTES)
                except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                    continue
                if (
                    not isinstance(guard, (bytes, bytearray))
                    or len(guard) != _RELATIVE_CALL_SIZE_BYTES
                    or guard[0] != _X86_RELATIVE_JUMP_OPCODE
                    or self._x86_relative_branch_target(guard_address, guard) != cave_address + run_size
                ):
                    continue
                guard_instructions = self._macho_disassembly(binary, f"pdj 1 @ 0x{guard_address:x}")
                cave_instructions = self._macho_disassembly(binary, f"pdj {run_size} @ 0x{cave_address:x}")
                if guard_instructions is None or cave_instructions is None:
                    continue
                has_xrefs = self._has_incoming_references(binary, cave_address, cave_address + run_size, 1)
                if (
                    len(guard_instructions) == 1
                    and guard_instructions[0].get("reloc") is False
                    and len(cave_instructions) == run_size
                    and all(item.get("reloc") is False and item.get("type") == "nop" for item in cave_instructions)
                    and has_xrefs is False
                ):
                    caves.append(CodeCave(cave_address, run_size, name, True))
        return caves

    @staticmethod
    def _is_arm64_macho(binary: Any) -> bool:
        """Return whether the selected Mach-O slice is little-endian AArch64."""
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, RuntimeError, TypeError):
            return False
        if not isinstance(arch_info, dict):
            return False
        arch = str(arch_info.get("arch", "")).lower()
        endian = str(arch_info.get("endian", "")).lower()
        return (
            arch in {"arm", "arm64", "aarch64"} and arch_info.get("bits") == _ARM64_BITS and endian in {"little", "le"}
        )

    @staticmethod
    def _is_arm32_macho(binary: Any) -> bool:
        """Return whether the selected Mach-O slice is little-endian ARMv7/A32."""
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, RuntimeError, TypeError):
            return False
        if not isinstance(arch_info, dict):
            return False
        return (
            str(arch_info.get("arch", "")).lower() == "arm"
            and arch_info.get("bits") == _ARM32_BITS
            and str(arch_info.get("machine", "")).lower() in {"v7", "armv7"}
            and str(arch_info.get("endian", "")).lower() in {"little", "le"}
        )

    @classmethod
    def _is_arm32_macho_executable(cls, binary: Any) -> bool:
        """Require an exact 32-bit little-endian MH_EXECUTE ARM Mach-O header."""
        if not cls._is_arm32_macho(binary):
            return False
        try:
            with Path(binary.path).open("rb") as stream:
                header = stream.read(_MACHO_HEADER_SIZE_BYTES)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        # MH_MAGIC (little-endian 32-bit) followed by cputype ARM and filetype MH_EXECUTE.
        return (
            len(header) == _MACHO_HEADER_SIZE_BYTES
            and header[:4] == bytes.fromhex("cefaedfe")
            and int.from_bytes(header[4:8], "little", signed=True) == _MACHO_ARM_CPU_TYPE
            and int.from_bytes(header[8:12], "little", signed=True) & 0x00FFFFFF == _MACHO_ARMV7_CPU_SUBTYPE
            and int.from_bytes(header[12:16], "little") == _MACHO_EXECUTE_FILETYPE
        )

    @staticmethod
    def _arm32_branch_target(address: int, instruction: int) -> int | None:
        """Decode an unconditional A32 B/BL instruction target."""
        if instruction & _ARM32_CONDITION_MASK != _ARM32_CONDITION_AL or instruction & _ARM32_BRANCH_MASK not in {
            _ARM32_B_OPCODE,
            _ARM32_BL_OPCODE,
        }:
            return None
        immediate = instruction & 0x00FFFFFF
        if immediate & 0x00800000:
            immediate -= 1 << 24
        return address + 8 + immediate * _ARM32_INSTRUCTION_SIZE_BYTES

    @classmethod
    def _encode_arm32_branch(cls, address: int, target: int, *, link: bool) -> bytes | None:
        """Encode a range-checked unconditional A32 B or BL instruction."""
        displacement = target - (address + 8)
        if displacement % _ARM32_INSTRUCTION_SIZE_BYTES:
            return None
        immediate = displacement // _ARM32_INSTRUCTION_SIZE_BYTES
        if not _ARM32_BRANCH_IMMEDIATE_MIN <= immediate <= _ARM32_BRANCH_IMMEDIATE_MAX:
            return None
        opcode = _ARM32_BL_OPCODE if link else _ARM32_B_OPCODE
        return (0xE0000000 | opcode | (immediate & 0x00FFFFFF)).to_bytes(4, "little")

    @staticmethod
    def _is_arm64_pe(binary: Any) -> bool:
        """Require both disassembler metadata and the on-disk PE header to be ARM64."""
        try:
            arch_info = binary.get_arch_info()
            header = read_pe_header(Path(binary.path)) or {}
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        if not isinstance(arch_info, dict):
            return False
        return (
            str(arch_info.get("format", "")).upper() == "PE32+"
            and str(arch_info.get("machine", "")).upper() == "ARM64"
            and arch_info.get("bits") == _ARM64_BITS
            and str(arch_info.get("endian", "")).lower() in {"little", "le"}
            and header.get("machine") == _PE_ARM64_MACHINE
            and header.get("is_pe32_plus") is True
        )

    @staticmethod
    def _is_armnt_pe(binary: Any) -> bool:
        try:
            arch_info = binary.get_arch_info()
            header = read_pe_header(binary.path) or {}
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return bool(
            isinstance(arch_info, dict)
            and str(arch_info.get("format", "")).upper() == "PE32"
            and str(arch_info.get("arch", "")).lower() == "arm"
            and arch_info.get("bits") == _ARMNT_BITS
            and str(arch_info.get("endian", "")).lower() in {"little", "le"}
            and header.get("machine") == _PE_ARMNT_MACHINE
            and header.get("is_pe32_plus") is False
        )

    def _is_arm64_target(self, binary: Any) -> bool:
        binary_format = self._get_binary_format(binary)
        return (
            (binary_format == "Mach-O" and self._is_arm64_macho(binary))
            or (binary_format == "PE" and self._is_arm64_pe(binary))
            or (binary_format == "ELF" and self._has_elf_aarch64_exec_header(binary))
        )

    @staticmethod
    def _has_elf_aarch64_exec_header(binary: Any) -> bool:
        try:
            arch_info = binary.get_arch_info()
            with Path(binary.path).open("rb") as elf_file:
                header = elf_file.read(_ELF_E_TYPE_MACHINE_HEADER_SIZE_BYTES)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return bool(
            ImportTableObfuscationPass._is_elf_aarch64_arch(arch_info)
            and len(header) == _ELF_E_TYPE_MACHINE_HEADER_SIZE_BYTES
            and header[:6] == b"\x7fELF\x02\x01"
            and struct.unpack_from("<HH", header, 16) == (_ELF_ET_EXEC, _ELF_AARCH64_MACHINE)
        )

    @staticmethod
    def _is_elf_aarch64_exec(binary: Any) -> bool:
        """Accept only little-endian ELF64 AArch64 fixed-address executables."""
        try:
            arch_info = binary.get_arch_info()
            raw = Path(binary.path).read_bytes()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        if (
            not isinstance(arch_info, dict)
            or not ImportTableObfuscationPass._is_elf_aarch64_arch(arch_info)
            or len(raw) < _ELF64_HEADER_SIZE_BYTES
            or raw[:6] != b"\x7fELF\x02\x01"
        ):
            return False
        e_type, machine = struct.unpack_from("<HH", raw, 16)
        phoff = struct.unpack_from("<Q", raw, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", raw, 54)
        if (
            e_type != _ELF_ET_EXEC
            or machine != _ELF_AARCH64_MACHINE
            or phentsize != _ELF64_PROGRAM_HEADER_SIZE_BYTES
            or not phnum
            or phoff > len(raw)
            or phnum > (len(raw) - phoff) // phentsize
        ):
            return False
        loads: list[tuple[int, int, int, int, int]] = []
        for index in range(phnum):
            p_type, flags, offset, vaddr, _, file_size, mem_size, align = struct.unpack_from(
                "<IIQQQQQQ", raw, phoff + index * phentsize
            )
            if p_type != _ELF_PT_LOAD:
                continue
            if (
                file_size > mem_size
                or offset > len(raw)
                or file_size > len(raw) - offset
                or (align > 1 and (align & (align - 1) or offset % align != vaddr % align))
            ):
                return False
            loads.append((vaddr, vaddr + mem_size, offset, offset + file_size, flags))
        if not loads or not any(flags & _ELF_PF_X for *_, flags in loads):
            return False
        loads.sort()
        return all(left[1] <= right[0] for left, right in pairwise(loads))

    @staticmethod
    def _is_elf_aarch64_arch(arch_info: Any) -> bool:
        return bool(
            isinstance(arch_info, dict)
            and str(arch_info.get("format", "")).upper() == "ELF64"
            and arch_info.get("bits") == _ARM64_BITS
            and str(arch_info.get("endian", "")).lower() in {"little", "le"}
            and "aarch64" in str(arch_info.get("machine", "")).lower()
        )

    @staticmethod
    def _is_elf_arm32_arch(arch_info: Any) -> bool:
        return bool(
            isinstance(arch_info, dict)
            and str(arch_info.get("format", "")).upper() == "ELF32"
            and arch_info.get("bits") == _ARM32_BITS
            and str(arch_info.get("endian", "")).lower() in {"little", "le"}
            and str(arch_info.get("machine", "")).upper() == "ARM"
        )

    @staticmethod
    def _elf_arm32_exec_layout(  # noqa: PLR0911
        binary: Any,
    ) -> tuple[int, list[tuple[int, int, int, int, int]]] | None:
        """Accept only bounded, non-PIE ELF32 ARM executables with unambiguous loads."""
        try:
            arch_info = binary.get_arch_info()
            raw = Path(binary.path).read_bytes()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if (
            not ImportTableObfuscationPass._is_elf_arm32_arch(arch_info)
            or len(raw) < _ELF32_HEADER_SIZE_BYTES
            or raw[:6] != b"\x7fELF\x01\x01"
        ):
            return None
        e_type, machine = struct.unpack_from("<HH", raw, 16)
        entry = struct.unpack_from("<I", raw, 24)[0]
        phoff = struct.unpack_from("<I", raw, 28)[0]
        phentsize, phnum = struct.unpack_from("<HH", raw, 42)
        if (
            e_type != _ELF_ET_EXEC
            or machine != _ELF_ARM_MACHINE
            or phentsize != _ELF32_PROGRAM_HEADER_SIZE_BYTES
            or not phnum
            or phoff > len(raw)
            or phnum > (len(raw) - phoff) // phentsize
        ):
            return None
        loads: list[tuple[int, int, int, int, int]] = []
        for index in range(phnum):
            p_type, offset, vaddr, _, file_size, mem_size, flags, align = struct.unpack_from(
                "<IIIIIIII", raw, phoff + index * phentsize
            )
            if p_type != _ELF_PT_LOAD:
                continue
            if (
                not mem_size
                or file_size > mem_size
                or offset > len(raw)
                or file_size > len(raw) - offset
                or vaddr > 0xFFFFFFFF - mem_size
                or flags & (_ELF_PF_W | _ELF_PF_X) == (_ELF_PF_W | _ELF_PF_X)
                or (align > 1 and (align & (align - 1) or offset % align != vaddr % align))
            ):
                return None
            loads.append((vaddr, vaddr + mem_size, offset, offset + file_size, flags))
        if not loads:
            return None
        loads.sort()
        if any(left[1] > right[0] for left, right in pairwise(loads)):
            return None
        for left, right in pairwise(loads):
            overlap_start = max(left[0] & ~0xFFF, right[0] & ~0xFFF)
            overlap_end = min((left[1] + 0xFFF) & ~0xFFF, (right[1] + 0xFFF) & ~0xFFF)
            if overlap_start < overlap_end:
                left_page_offset = (left[2] & ~0xFFF) + overlap_start - (left[0] & ~0xFFF)
                right_page_offset = (right[2] & ~0xFFF) + overlap_start - (right[0] & ~0xFFF)
                if left_page_offset != right_page_offset or left[4] != right[4]:
                    return None
        if not any(
            start <= entry < start + file_end - file_offset and flags & _ELF_PF_X
            for start, _end, file_offset, file_end, flags in loads
            if file_end > file_offset
        ):
            return None
        return entry, loads

    @classmethod
    def _is_elf_arm32_exec(cls, binary: Any) -> bool:
        return cls._elf_arm32_exec_layout(binary) is not None

    def _find_elf_aarch64_caves(self, binary: Any) -> list[CodeCave]:  # noqa: PLR0911, PLR0912, PLR0915
        """Find bounded guarded NOP runs in file-backed executable ELF .text."""
        if not self._is_elf_aarch64_exec(binary):
            return []
        try:
            raw = Path(binary.path).read_bytes()
            entry_address = struct.unpack_from("<Q", raw, 24)[0]
            phoff = struct.unpack_from("<Q", raw, 32)[0]
            phentsize, phnum = struct.unpack_from("<HH", raw, 54)
            symbols = binary.r2.cmdj("isj")
            functions = binary.get_functions()
            executable_loads = []
            for index in range(phnum):
                p_type, flags, offset, vaddr, _, file_size, _, _ = struct.unpack_from(
                    "<IIQQQQQQ", raw, phoff + index * phentsize
                )
                if p_type == _ELF_PT_LOAD and flags & _ELF_PF_X:
                    executable_loads.append((vaddr, vaddr + file_size, offset))
        except (AttributeError, OSError, RuntimeError, struct.error, TypeError, ValueError):
            return []
        if not isinstance(symbols, list) or not isinstance(functions, list):
            return []

        symbol_ranges: list[tuple[int, int]] = []
        function_records: list[tuple[int, int, str]] = []
        for item in symbols:
            if not isinstance(item, dict):
                return []
            address = item.get("vaddr", item.get("addr"))
            size = item.get("size", 0)
            if not isinstance(address, int) or not isinstance(size, int) or address < 0 or size < 0:
                return []
            symbol_ranges.append((address, address + max(size, 1)))
        for item in functions:
            if not isinstance(item, dict):
                return []
            address, size, name = item.get("addr"), item.get("size"), item.get("name")
            if not isinstance(address, int) or not isinstance(size, int) or not isinstance(name, str):
                return []
            if address < 0 or size < 0:
                return []
            function_records.append((address, address + max(size, 1), name))

        caves: list[CodeCave] = []
        for section in binary.get_sections():
            name = str(section.get("name", ""))
            address = int(section.get("vaddr", 0))
            file_offset = int(section.get("paddr", -1))
            size = min(int(section.get("size", 0)), int(section.get("vsize", section.get("size", 0))))
            if (
                name != ".text"
                or "x" not in str(section.get("perm", "")).lower()
                or address % _ARM64_INSTRUCTION_SIZE_BYTES
                or size < _MIN_ARM64_GUARDED_CAVE_SIZE_BYTES
                or not any(
                    start <= address and address + size <= end and file_offset == base + address - start
                    for start, end, base in executable_loads
                )
            ):
                continue
            data = binary.read_bytes(address, size)
            if len(data) != size:
                continue
            offset = _ARM64_INSTRUCTION_SIZE_BYTES
            while offset + _ARM64_INSTRUCTION_SIZE_BYTES <= size:
                if data[offset : offset + 4] != _ARM64_NOP:
                    offset += _ARM64_INSTRUCTION_SIZE_BYTES
                    continue
                start = offset
                while offset + 4 <= size and data[offset : offset + 4] == _ARM64_NOP:
                    offset += _ARM64_INSTRUCTION_SIZE_BYTES
                run_size = offset - start
                if not _MIN_ARM64_GUARDED_CAVE_SIZE_BYTES <= run_size <= _MAX_ELF_ARM64_CAVE_SIZE_BYTES:
                    continue
                cave_address = address + start
                guard_address = cave_address - _ARM64_INSTRUCTION_SIZE_BYTES
                guard = int.from_bytes(data[start - 4 : start], "little")
                if (
                    guard & _ARM64_BRANCH_MASK != _ARM64_B_OPCODE
                    or self._arm64_branch_target(guard_address, guard) != cave_address + run_size
                ):
                    continue
                try:
                    instructions = binary.r2.cmdj(f"pdj {run_size // 4} @ 0x{cave_address:x}") or []
                    guard_instructions = binary.r2.cmdj(f"pdj 1 @ 0x{guard_address:x}") or []
                    landing_instructions = binary.r2.cmdj(f"pdj 1 @ 0x{cave_address + run_size:x}") or []
                except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                    continue
                referenced = self._has_incoming_references(
                    binary, cave_address, cave_address + run_size, _ARM64_INSTRUCTION_SIZE_BYTES
                )
                if (
                    len(instructions) == run_size // 4
                    and all(
                        item.get("reloc") is False
                        and str(item.get("opcode", "")).lower() == "nop"
                        and item.get("size") == _ARM64_INSTRUCTION_SIZE_BYTES
                        for item in instructions
                    )
                    and len(guard_instructions) == 1
                    and guard_instructions[0].get("reloc") is False
                    and len(landing_instructions) == 1
                    and str(landing_instructions[0].get("opcode", "")).lower() == "ret"
                    and landing_instructions[0].get("size") == _ARM64_INSTRUCTION_SIZE_BYTES
                    and landing_instructions[0].get("reloc") is False
                    and not cave_address <= entry_address < cave_address + run_size
                    and not any(cave_address < end and start < cave_address + run_size for start, end in symbol_ranges)
                    and not any(
                        cave_address < end
                        and start < cave_address + run_size
                        and not (
                            name.startswith("fcn.")
                            and start == guard_address
                            and end == cave_address + run_size + _ARM64_INSTRUCTION_SIZE_BYTES
                        )
                        for start, end, name in function_records
                    )
                    and referenced is False
                ):
                    caves.append(CodeCave(cave_address, run_size, name, True))
        return caves

    @staticmethod
    def _valid_elf_aarch64_import(binary: Any, imported: dict[str, Any]) -> bool:
        """Require a named AArch64 JUMP_SLOT relocation in writable non-code memory."""
        name = imported.get("name")
        plt_address = imported.get("address")
        if not isinstance(name, str) or not name or not isinstance(plt_address, int) or not plt_address:
            return False
        try:
            imports = binary.r2.cmdj("iij") or []
            relocations = binary.r2.cmdj("irj") or []
            plt_entries = [item for item in imports if item.get("name") == name and item.get("plt") == plt_address]
            matching_relocations = [
                item for item in relocations if item.get("name") == name and item.get("ntype") == _ELF64_JUMP_SLOT
            ]
            if len(plt_entries) != 1 or len(matching_relocations) != 1:
                return False
            got_address = matching_relocations[0].get("vaddr")
            if not isinstance(got_address, int) or not got_address:
                return False
            return any(
                str(section.get("name", "")) == ".got.plt"
                and int(section.get("vaddr", -1))
                <= got_address
                < int(section.get("vaddr", -1)) + int(section.get("size", 0))
                and "w" in str(section.get("perm", "")).lower()
                and "x" not in str(section.get("perm", "")).lower()
                for section in binary.get_sections()
            ) and any(
                "x" in str(section.get("perm", "")).lower()
                and int(section.get("vaddr", -1))
                <= plt_address
                < int(section.get("vaddr", -1)) + int(section.get("size", 0))
                for section in binary.get_sections()
            )
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False

    def _find_elf_arm32_caves(self, binary: Any) -> list[CodeCave]:  # noqa: PLR0911, PLR0912, PLR0915
        """Find guarded A32 NOP runs in the file-backed executable .text section."""
        layout = self._elf_arm32_exec_layout(binary)
        if layout is None:
            return []
        entry_address, loads = layout
        try:
            sections = binary.get_sections()
            functions = binary.get_functions()
            symbols = binary.r2.cmdj("isj")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return []
        if not isinstance(sections, list) or not isinstance(functions, list) or not isinstance(symbols, list):
            return []
        text_sections = [section for section in sections if section.get("name") == ".text"]
        if len(text_sections) != 1:
            return []
        section = text_sections[0]
        try:
            address = int(section.get("vaddr", -1))
            file_offset = int(section.get("paddr", -1))
            size = min(int(section.get("size", 0)), int(section.get("vsize", section.get("size", 0))))
            permissions = str(section.get("perm", "")).lower()
        except (TypeError, ValueError):
            return []
        if (
            address < 0
            or file_offset < 0
            or address % _ARM32_INSTRUCTION_SIZE_BYTES
            or file_offset % _ARM32_INSTRUCTION_SIZE_BYTES
            or size < _ARM32_INSTRUCTION_SIZE_BYTES * 2
            or size % _ARM32_INSTRUCTION_SIZE_BYTES
            or "x" not in permissions
            or "w" in permissions
            or not any(
                start <= address
                and address + size <= end
                and file_offset == base + address - start
                and file_offset + size <= file_end
                and flags & _ELF_PF_X
                and not flags & _ELF_PF_W
                for start, end, base, file_end, flags in loads
            )
        ):
            return []
        try:
            data = binary.read_bytes(address, size)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return []
        if len(data) != size:
            return []

        reserved: list[tuple[int, int]] = [(entry_address, entry_address + 1)]
        for item in symbols:
            if not isinstance(item, dict):
                return []
            symbol_address = item.get("vaddr", item.get("addr"))
            symbol_size = item.get("size", 0)
            if (
                not isinstance(symbol_address, int)
                or not isinstance(symbol_size, int)
                or symbol_address < 0
                or symbol_size < 0
            ):
                return []
            reserved.append((symbol_address, symbol_address + max(symbol_size, 1)))
        for function in functions:
            if not isinstance(function, dict):
                return []
            function_address, function_size = function.get("addr"), function.get("size")
            if (
                not isinstance(function_address, int)
                or not isinstance(function_size, int)
                or function_address < 0
                or function_size < 0
            ):
                return []
            reserved.append((function_address, function_address + max(function_size, 1)))

        caves: list[CodeCave] = []
        offset = 0
        while offset + _ARM32_INSTRUCTION_SIZE_BYTES <= size:
            if data[offset : offset + 4] != _ARM32_NOP:
                offset += _ARM32_INSTRUCTION_SIZE_BYTES
                continue
            run_start = offset
            while offset + 4 <= size and data[offset : offset + 4] == _ARM32_NOP:
                offset += _ARM32_INSTRUCTION_SIZE_BYTES
            run_size = offset - run_start
            if run_size > _ARM32_MAX_CAVE_SIZE_BYTES or run_start < _ARM32_INSTRUCTION_SIZE_BYTES:
                continue
            cave_address = address + run_start
            guard_address = cave_address - _ARM32_INSTRUCTION_SIZE_BYTES
            guard = int.from_bytes(data[run_start - 4 : run_start], "little")
            if (
                guard & _ARM32_CONDITION_MASK != _ARM32_CONDITION_AL
                or guard & _ARM32_BRANCH_MASK != _ARM32_B_OPCODE
                or self._arm32_branch_target(guard_address, guard) != cave_address + run_size
                or any(cave_address < end and start < cave_address + run_size for start, end in reserved)
            ):
                continue
            try:
                instructions = binary.r2.cmdj(f"pdj {run_size // 4} @ 0x{cave_address:x}")
                guard_instructions = binary.r2.cmdj(f"pdj 1 @ 0x{guard_address:x}")
                references = [
                    binary.r2.cmdj(f"axtj @ 0x{target:x}")
                    for target in range(cave_address, cave_address + run_size, _ARM32_INSTRUCTION_SIZE_BYTES)
                ]
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                continue
            if (
                isinstance(instructions, list)
                and len(instructions) == run_size // 4
                and all(
                    instruction.get("reloc") is False
                    and str(instruction.get("opcode", "")).lower() == "nop"
                    and instruction.get("size") == _ARM32_INSTRUCTION_SIZE_BYTES
                    for instruction in instructions
                )
                and isinstance(guard_instructions, list)
                and len(guard_instructions) == 1
                and guard_instructions[0].get("reloc") is False
                and guard_instructions[0].get("size") == _ARM32_INSTRUCTION_SIZE_BYTES
                and all(isinstance(reference, list) and not reference for reference in references)
            ):
                caves.append(CodeCave(cave_address, run_size, ".text", True))
        return caves

    @staticmethod
    def _valid_elf_arm32_import(binary: Any, imported: dict[str, Any]) -> bool:
        """Require a uniquely resolved R_ARM_JUMP_SLOT import and executable PLT stub."""
        name, plt_address = imported.get("name"), imported.get("address")
        if not isinstance(name, str) or not name or not isinstance(plt_address, int) or not plt_address:
            return False
        try:
            imports = binary.r2.cmdj("iij")
            relocations = binary.r2.cmdj("irj")
            sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        if not isinstance(imports, list) or not isinstance(relocations, list) or not isinstance(sections, list):
            return False
        plt_entries = [item for item in imports if item.get("name") == name and item.get("plt") == plt_address]
        slots = [item for item in relocations if item.get("name") == name and item.get("ntype") == _ELF_ARM_JUMP_SLOT]
        if len(plt_entries) != 1 or len(slots) != 1 or not isinstance(slots[0].get("vaddr"), int):
            return False
        got_address = slots[0]["vaddr"]
        got_sections = [
            section
            for section in sections
            if str(section.get("name", "")) == ".got.plt"
            and isinstance(section.get("vaddr"), int)
            and isinstance(section.get("size"), int)
            and section["vaddr"] <= got_address < section["vaddr"] + section["size"]
            and "w" in str(section.get("perm", "")).lower()
            and "x" not in str(section.get("perm", "")).lower()
        ]
        plt_sections = [
            section
            for section in sections
            if str(section.get("name", "")) in {".plt", ".plt.sec"}
            and isinstance(section.get("vaddr"), int)
            and isinstance(section.get("size"), int)
            and section["vaddr"] <= plt_address < section["vaddr"] + section["size"]
            and "x" in str(section.get("perm", "")).lower()
        ]
        return len(got_sections) == len(plt_sections) == 1

    def _is_armnt_target(self, binary: Any) -> bool:
        return self._get_binary_format(binary) == "PE" and self._is_armnt_pe(binary)

    @staticmethod
    def _thumb_wide_branch_target(address: int, instruction: bytes, *, link: bool | None = None) -> int | None:
        if len(instruction) != _ARMNT_INSTRUCTION_SIZE_BYTES * 2:
            return None
        first = int.from_bytes(instruction[:2], "little")
        second = int.from_bytes(instruction[2:], "little")
        branch_kind = second & _ARMNT_BL_SECOND_MASK
        if (
            first & _ARMNT_BL_FIRST_MASK != _ARMNT_BL_FIRST
            or branch_kind not in {_ARMNT_BL_SECOND, _ARMNT_BW_SECOND}
            or (link is True and branch_kind != _ARMNT_BL_SECOND)
            or (link is False and branch_kind != _ARMNT_BW_SECOND)
        ):
            return None
        sign = (first >> 10) & 1
        j1, j2 = (second >> 13) & 1, (second >> 11) & 1
        i1, i2 = 1 ^ j1 ^ sign, 1 ^ j2 ^ sign
        immediate = (sign << 24) | (i1 << 23) | (i2 << 22) | ((first & 0x03FF) << 12) | ((second & 0x07FF) << 1)
        if sign:
            immediate -= 1 << 25
        return address + 4 + immediate

    @staticmethod
    def _encode_thumb_wide_branch(address: int, target: int, *, link: bool) -> bytes | None:
        displacement = target - (address + 4)
        if displacement % 2 or not -(1 << 24) <= displacement < (1 << 24):
            return None
        sign = (displacement >> 24) & 1
        immediate = displacement & 0x01FFFFFF
        i1, i2 = (immediate >> 23) & 1, (immediate >> 22) & 1
        j1, j2 = 1 ^ i1 ^ sign, 1 ^ i2 ^ sign
        first = 0xF000 | (sign << 10) | ((immediate >> 12) & 0x03FF)
        second = (0xD000 if link else _ARMNT_BW_SECOND) | (j1 << 13) | (j2 << 11) | ((immediate >> 1) & 0x07FF)
        return first.to_bytes(2, "little") + second.to_bytes(2, "little")

    @staticmethod
    def _thumb_branch_target(address: int, instruction: bytes) -> int | None:
        if len(instruction) != _ARMNT_INSTRUCTION_SIZE_BYTES:
            return None
        word = int.from_bytes(instruction, "little")
        if word & _ARMNT_B_MASK != _ARMNT_B_OPCODE:
            return None
        immediate = word & 0x07FF
        if immediate & 0x0400:
            immediate -= 0x0800
        return address + 4 + immediate * 2

    @staticmethod
    def _resolve_pe_armnt_import_thunk(r2: Any, iat_address: int, image_base: int) -> int | None:
        iat_addresses = {iat_address, image_base + iat_address}
        for function in r2.cmdj("aflj") or []:
            address = function.get("addr", function.get("offset"))
            if not isinstance(address, int):
                continue
            instructions = r2.cmdj(f"pdj {_ARMNT_IMPORT_THUNK_INSTRUCTION_COUNT} @ 0x{address:x}") or []
            if len(instructions) != _ARMNT_IMPORT_THUNK_INSTRUCTION_COUNT or any(
                instruction.get("reloc") is not False for instruction in instructions
            ):
                continue
            first, second, third = (str(instruction.get("disasm", "")).lower() for instruction in instructions)
            if (
                not first.startswith("movw ip,")
                or not second.startswith("movt ip,")
                or third not in {"ldr pc, [ip]", "ldr.w pc, [ip]"}
            ):
                continue
            try:
                pointer = (int(second.rsplit(",", 1)[1], 0) << 16) | int(first.rsplit(",", 1)[1], 0)
            except (IndexError, ValueError):
                continue
            if pointer in iat_addresses or pointer + image_base in iat_addresses:
                return address
        return None

    @staticmethod
    def _arm64_branch_target(address: int, instruction: int) -> int | None:
        """Decode an immediate AArch64 B/BL target."""
        if instruction & _ARM64_BRANCH_MASK not in {_ARM64_B_OPCODE, _ARM64_BL_OPCODE}:
            return None
        immediate = instruction & 0x03FFFFFF
        if immediate & 0x02000000:
            immediate -= 1 << 26
        return address + immediate * _ARM64_INSTRUCTION_SIZE_BYTES

    @staticmethod
    def _encode_arm64_branch(address: int, target: int, *, link: bool) -> bytes | None:
        """Encode a range-checked immediate AArch64 B/BL instruction."""
        displacement = target - address
        if displacement % _ARM64_INSTRUCTION_SIZE_BYTES:
            return None
        immediate = displacement // _ARM64_INSTRUCTION_SIZE_BYTES
        if not _ARM64_BRANCH_IMMEDIATE_MIN <= immediate <= _ARM64_BRANCH_IMMEDIATE_MAX:
            return None
        opcode = _ARM64_BL_OPCODE if link else _ARM64_B_OPCODE
        return (opcode | (immediate & 0x03FFFFFF)).to_bytes(4, "little")

    @staticmethod
    def _normalise_import_entries(
        entries: list[dict[str, Any]], address_keys: tuple[str, ...], default_type: str
    ) -> list[dict[str, Any]]:
        imports = []
        for entry in entries:
            name = entry.get("name", "")
            address = next((entry.get(key, 0) for key in address_keys if entry.get(key, 0)), 0)
            if name and address:
                imports.append(
                    {
                        "name": name,
                        "address": address,
                        "type": entry.get("type", default_type),
                        "section": entry.get("section", ""),
                    }
                )
        return imports

    def _get_imports_elf(self, binary: Any) -> list[dict[str, Any]]:
        """
        Get imports from ELF binary using relocations.

        Args:
            binary: Any instance

        Returns:
            List of import dictionaries
        """
        imports: list[dict[str, Any]] = []

        try:
            r2 = binary.r2
            if r2 is None:
                return imports
            import_info = r2.cmdj("iij") or []
            imports = self._normalise_import_entries(import_info, ("plt", "vaddr", "addr"), "import")
            if imports:
                return imports
            relocs = r2.cmdj("irj") or []
            imports = self._normalise_import_entries(relocs, ("addr",), "unknown")
        except Exception as e:
            logger.debug(f"Failed to get ELF relocations: {e}")

        if not imports:
            try:
                r2 = binary.r2
                if r2 is None:
                    return imports
                symbols = r2.cmdj("isj") or []
                for sym in symbols:
                    if sym.get("is_imported", False) or sym.get("type", "") == "FUNC":
                        name = sym.get("name", "")
                        addr = sym.get("vaddr", 0)
                        if name and addr:
                            imports.append(
                                {
                                    "name": name,
                                    "address": addr,
                                    "type": "import",
                                    "section": "",
                                }
                            )
            except Exception as e:
                logger.debug(f"Failed to get ELF symbols: {e}")

        return imports

    def _get_imports_pe(self, binary: Any) -> list[dict[str, Any]]:
        """
        Get imports from PE binary.

        Args:
            binary: Any instance

        Returns:
            List of import dictionaries
        """
        imports: list[dict[str, Any]] = []

        try:
            r2 = binary.r2
            if r2 is None:
                return imports
            arm64_pe = self._is_arm64_pe(binary)
            armnt_pe = self._is_armnt_pe(binary)
            header = read_pe_header(binary.path) or {} if armnt_pe else {}
            image_base = int(header.get("image_base", 0))
            import_info = r2.cmdj("iij") or []
            functions: list[dict[str, Any]] | None = None
            for imp in import_info:
                name = imp.get("name", "")
                addr = imp.get("plt", 0) or imp.get("vaddr", 0)
                if name and addr:
                    xrefs = r2.cmdj(f"axtj @ {addr}") or []
                    thunk = next(
                        (
                            xref.get("from")
                            for xref in xrefs
                            if str(xref.get("opcode", "")).lower().startswith("jmp ") and xref.get("from")
                        ),
                        0,
                    )
                    if not thunk and arm64_pe:
                        thunk = self._resolve_pe_arm64_import_thunk(r2, addr)
                    if not thunk and armnt_pe:
                        thunk = self._resolve_pe_armnt_import_thunk(r2, addr, image_base)
                    if not thunk:
                        import_name = name.lower().lstrip("_")
                        if functions is None:
                            functions = binary.get_functions()
                        thunk = next(
                            (
                                function.get("addr")
                                for function in functions
                                if str(function.get("name", "")).lower().removeprefix("sym.").lstrip("_") == import_name
                                and isinstance(function.get("addr"), int)
                                and binary.read_bytes(function["addr"], 2) == b"\xff\x25"
                            ),
                            0,
                        )
                    imports.append(
                        {
                            "name": name,
                            "address": thunk or addr,
                            "dll": imp.get("libname", ""),
                            "type": "import",
                            "ordinal": imp.get("ordinal", 0),
                        }
                    )
        except Exception as e:
            logger.debug(f"Failed to get PE imports: {e}")

        return imports

    @staticmethod
    def _resolve_pe_arm64_import_thunk(r2: Any, iat_address: int) -> int | None:
        """Resolve only the verified ADRP/LDR/BR import thunk shape."""
        for xref in r2.cmdj(f"axtj @ {iat_address}") or []:
            load_address = xref.get("from")
            if not isinstance(load_address, int) or load_address < _ARM64_INSTRUCTION_SIZE_BYTES:
                continue
            thunk_address = load_address - _ARM64_INSTRUCTION_SIZE_BYTES
            instructions = r2.cmdj(f"pdj {_ARM64_IMPORT_THUNK_INSTRUCTION_COUNT} @ 0x{thunk_address:x}") or []
            if len(instructions) != _ARM64_IMPORT_THUNK_INSTRUCTION_COUNT or any(
                item.get("reloc") is not False for item in instructions
            ):
                continue
            first, second, third = instructions
            references = second.get("refs") or []
            if (
                first.get("addr") == thunk_address
                and second.get("addr") == thunk_address + _ARM64_INSTRUCTION_SIZE_BYTES
                and third.get("addr") == thunk_address + 2 * _ARM64_INSTRUCTION_SIZE_BYTES
                and str(first.get("disasm", "")).lower().startswith("adrp x16,")
                and str(second.get("disasm", "")).lower().startswith("ldr x16, [x16,")
                and any(reference.get("addr") == iat_address for reference in references)
                and str(third.get("disasm", "")).lower() == "br x16"
            ):
                return thunk_address
        return None

    def _get_imports_macho(self, binary: Any) -> list[dict[str, Any]]:
        """Get Mach-O imports by their executable stub addresses."""
        try:
            r2 = binary.r2
            if r2 is None:
                return []
            entries = r2.cmdj("iij") or []
            imports = self._normalise_import_entries(entries, ("plt", "vaddr", "addr"), "import")
            sections = binary.get_sections()
            for imported in imports:
                imported_address = imported.get("address")
                if not isinstance(imported_address, int):
                    continue
                candidates: set[int] = set()
                for section in sections:
                    if not str(section.get("name", "")).lower().endswith("__stubs"):
                        continue
                    try:
                        virtual_address = int(section["vaddr"])
                        file_offset = int(section["paddr"])
                        size = min(int(section.get("size", 0)), int(section.get("vsize", section.get("size", 0))))
                    except (KeyError, TypeError, ValueError):
                        continue
                    if size <= 0:
                        continue
                    if virtual_address <= imported_address < virtual_address + size:
                        candidates.add(imported_address)
                    if file_offset <= imported_address < file_offset + size:
                        candidates.add(virtual_address + imported_address - file_offset)
                if len(candidates) == 1:
                    imported["address"] = candidates.pop()
            return imports
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError) as error:
            logger.debug("Failed to get Mach-O imports: %s", error)
            return []

    def _generate_jump_stub_x86_64(self, binary: Any, target_addr: int, stub_addr: int) -> bytes | None:
        """
        Generate a jump stub for x86_64.

        Args:
            binary: Any instance for assembly
            target_addr: Target address to jump to

        Returns:
            Assembled jump stub bytes or None
        """
        del binary
        relative = target_addr - (stub_addr + _RELATIVE_JUMP_SIZE_BYTES)
        if relative < _SIGNED_32_MIN or relative > _SIGNED_32_MAX:
            logger.debug("Import target is out of range for a relative jump stub")
            return None
        return bytes([_X86_RELATIVE_JUMP_OPCODE]) + relative.to_bytes(4, "little", signed=True)

    def _generate_jump_stub_arm64(self, target_addr: int, stub_addr: int) -> bytes | None:
        """Generate an AArch64 tail branch to the original import stub."""
        return self._encode_arm64_branch(stub_addr, target_addr, link=False)

    def _generate_jump_stub_armnt(self, target_addr: int, stub_addr: int) -> bytes | None:
        """Generate a Thumb-2 tail branch to the original import thunk."""
        return self._encode_thumb_wide_branch(stub_addr, target_addr, link=False)

    def _find_arm64_macho_caves(self, binary: Any) -> list[CodeCave]:
        """Find guarded, aligned NOP runs in executable Mach-O text sections."""
        nop = _ARM64_NOP
        caves: list[CodeCave] = []
        for section in binary.get_sections():
            name = str(section.get("name", ""))
            address = int(section.get("vaddr", 0))
            size = int(section.get("size", section.get("vsize", 0)))
            permissions = str(section.get("perm", "")).lower()
            if "__text" not in name.lower() or "x" not in permissions or size < _MIN_ARM64_GUARDED_CAVE_SIZE_BYTES:
                continue
            data = binary.read_bytes(address, size)
            if not data:
                continue
            offset = 0
            while offset + len(nop) <= len(data):
                if data[offset : offset + len(nop)] != nop:
                    offset += _ARM64_INSTRUCTION_SIZE_BYTES
                    continue
                start = offset
                while data[offset : offset + len(nop)] == nop:
                    offset += len(nop)
                if offset - start < _MIN_EXECUTABLE_CAVE_SIZE_BYTES:
                    continue
                cave_address = address + start
                guard_address = cave_address - _ARM64_INSTRUCTION_SIZE_BYTES
                guard_bytes = binary.read_bytes(guard_address, _ARM64_INSTRUCTION_SIZE_BYTES)
                if len(guard_bytes) != _ARM64_INSTRUCTION_SIZE_BYTES:
                    continue
                guard = int.from_bytes(guard_bytes, "little")
                if (
                    guard & _ARM64_BRANCH_MASK != _ARM64_B_OPCODE
                    or self._arm64_branch_target(guard_address, guard) != address + offset
                ):
                    continue
                try:
                    guard_instructions = binary.r2.cmdj(f"pdj 1 @ {guard_address}") or []
                except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                    continue
                if self._has_incoming_reference(binary, cave_address) is not False:
                    continue
                if len(guard_instructions) != 1 or guard_instructions[0].get("reloc") is not False:
                    continue
                caves.append(
                    CodeCave(
                        address=cave_address,
                        size=_ARM64_INSTRUCTION_SIZE_BYTES,
                        section=name,
                        is_executable=True,
                    )
                )
        return caves

    def _find_arm32_macho_caves(self, binary: Any) -> list[CodeCave]:
        """Find guarded, aligned A32 NOP runs in executable Mach-O text."""
        caves: list[CodeCave] = []
        for name, address, data in self._executable_macho_text_sections(binary):
            size = len(data)
            if address % _ARM32_INSTRUCTION_SIZE_BYTES or size < _ARM32_INSTRUCTION_SIZE_BYTES * 3:
                continue
            offset = 0
            while offset + _ARM32_INSTRUCTION_SIZE_BYTES <= size:
                if data[offset : offset + 4] != _ARM32_NOP:
                    offset += _ARM32_INSTRUCTION_SIZE_BYTES
                    continue
                run_start = offset
                while data[offset : offset + 4] == _ARM32_NOP:
                    offset += _ARM32_INSTRUCTION_SIZE_BYTES
                run_size = offset - run_start
                cave_address = address + run_start
                if run_size < _ARM32_INSTRUCTION_SIZE_BYTES * 2 or run_size > _ARM32_MAX_CAVE_SIZE_BYTES:
                    continue
                guard_address = cave_address - _ARM32_INSTRUCTION_SIZE_BYTES
                if guard_address < 0:
                    continue
                try:
                    guard_bytes = binary.read_bytes(guard_address, _ARM32_INSTRUCTION_SIZE_BYTES)
                except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                    continue
                if not isinstance(guard_bytes, (bytes, bytearray)) or len(guard_bytes) != _ARM32_INSTRUCTION_SIZE_BYTES:
                    continue
                guard = int.from_bytes(guard_bytes, "little")
                if (
                    guard & _ARM32_CONDITION_MASK != _ARM32_CONDITION_AL
                    or guard & _ARM32_BRANCH_MASK != _ARM32_B_OPCODE
                    or self._arm32_branch_target(guard_address, guard) != cave_address + run_size
                ):
                    continue
                instructions = self._macho_disassembly(binary, f"pdj {run_size // 4} @ 0x{cave_address:x}")
                guard_instructions = self._macho_disassembly(binary, f"pdj 1 @ 0x{guard_address:x}")
                if instructions is None or guard_instructions is None:
                    continue
                referenced = self._has_incoming_references(
                    binary, cave_address, cave_address + run_size, _ARM32_INSTRUCTION_SIZE_BYTES
                )
                if (
                    len(instructions) == run_size // _ARM32_INSTRUCTION_SIZE_BYTES
                    and all(
                        item.get("reloc") is False
                        and str(item.get("opcode", "")).lower() == "nop"
                        and item.get("size") == _ARM32_INSTRUCTION_SIZE_BYTES
                        for item in instructions
                    )
                    and len(guard_instructions) == 1
                    and guard_instructions[0].get("reloc") is False
                    and referenced is False
                ):
                    caves.append(CodeCave(cave_address, run_size, name, True))
        return caves

    def _find_arm64_pe_caves(self, binary: Any) -> list[CodeCave]:
        """Find guarded, unreferenced NOP caves in PE .text without unwind data."""
        sections = binary.get_sections()
        if any(str(section.get("name", "")).lower() in {".pdata", ".xdata"} for section in sections):
            return []
        caves: list[CodeCave] = []
        for section in sections:
            name = str(section.get("name", ""))
            address = int(section.get("vaddr", 0))
            size = min(
                int(section.get("size", section.get("vsize", 0))),
                int(section.get("vsize", section.get("size", 0))),
            )
            if name.lower() != ".text" or "x" not in str(section.get("perm", "")).lower():
                continue
            data = binary.read_bytes(address, size)
            if len(data) != size:
                continue
            offset = 0
            while offset + _ARM64_INSTRUCTION_SIZE_BYTES <= size:
                if data[offset : offset + 4] != _ARM64_NOP:
                    offset += _ARM64_INSTRUCTION_SIZE_BYTES
                    continue
                run_start = offset
                while data[offset : offset + 4] == _ARM64_NOP:
                    offset += _ARM64_INSTRUCTION_SIZE_BYTES
                run_size = offset - run_start
                if run_size < _MIN_ARM64_GUARDED_CAVE_SIZE_BYTES:
                    continue
                cave_address = address + run_start
                guard_address = cave_address - _ARM64_INSTRUCTION_SIZE_BYTES
                guard_bytes = binary.read_bytes(guard_address, _ARM64_INSTRUCTION_SIZE_BYTES)
                if len(guard_bytes) != _ARM64_INSTRUCTION_SIZE_BYTES:
                    continue
                guard = int.from_bytes(guard_bytes, "little")
                if (
                    guard & _ARM64_BRANCH_MASK != _ARM64_B_OPCODE
                    or self._arm64_branch_target(guard_address, guard) != cave_address + run_size
                ):
                    continue
                try:
                    instructions = binary.r2.cmdj(f"pdj {run_size // 4} @ 0x{cave_address:x}") or []
                    guard_instructions = binary.r2.cmdj(f"pdj 1 @ 0x{guard_address:x}") or []
                except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                    continue
                valid_instructions = isinstance(instructions, list) and all(
                    isinstance(item, dict) for item in instructions
                )
                valid_guard = isinstance(guard_instructions, list) and all(
                    isinstance(item, dict) for item in guard_instructions
                )
                referenced = self._has_incoming_references(
                    binary, cave_address, cave_address + run_size, _ARM64_INSTRUCTION_SIZE_BYTES
                )
                if (
                    valid_instructions
                    and valid_guard
                    and len(instructions) == run_size // 4
                    and all(item.get("reloc") is False for item in instructions)
                    and len(guard_instructions) == 1
                    and guard_instructions[0].get("reloc") is False
                    and referenced is False
                ):
                    caves.append(CodeCave(cave_address, run_size, name, True))
        return caves

    def _find_armnt_pe_caves(self, binary: Any) -> list[CodeCave]:
        """Find only guarded, unreferenced Thumb NOP runs in PE .text."""
        sections = binary.get_sections()
        if not self._is_armnt_pe(binary) or any(
            str(section.get("name", "")).lower() in {".pdata", ".xdata"} for section in sections
        ):
            return []
        caves: list[CodeCave] = []
        for section in sections:
            name = str(section.get("name", ""))
            address = int(section.get("vaddr", 0))
            size = min(int(section.get("size", 0)), int(section.get("vsize", section.get("size", 0))))
            if name.lower() != ".text" or "x" not in str(section.get("perm", "")).lower():
                continue
            data = binary.read_bytes(address, size)
            if len(data) != size:
                continue
            offset = _ARMNT_INSTRUCTION_SIZE_BYTES
            while offset + _ARMNT_MIN_CAVE_SIZE_BYTES + _ARMNT_INSTRUCTION_SIZE_BYTES <= size:
                if data[offset : offset + 2] != _ARMNT_NOP:
                    offset += 2
                    continue
                run_start = offset
                while offset + 2 <= size and data[offset : offset + 2] == _ARMNT_NOP:
                    offset += 2
                run_size = offset - run_start
                cave_address = address + run_start
                guard_address = cave_address - _ARMNT_INSTRUCTION_SIZE_BYTES
                guard = data[run_start - _ARMNT_INSTRUCTION_SIZE_BYTES : run_start]
                guard_target = self._thumb_branch_target(guard_address, guard)
                if (
                    run_size < _ARMNT_MIN_CAVE_SIZE_BYTES
                    or run_size > _ARMNT_MAX_CAVE_SIZE_BYTES
                    or guard_target != cave_address + run_size
                    or data[offset : offset + 2] != _ARMNT_RETURN
                ):
                    continue
                try:
                    instructions = binary.r2.cmdj(f"pdj {run_size // 2} @ 0x{cave_address:x}") or []
                    guard_instructions = binary.r2.cmdj(f"pdj 1 @ 0x{guard_address:x}") or []
                except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                    continue
                if (
                    not isinstance(instructions, list)
                    or not all(isinstance(item, dict) for item in instructions)
                    or not isinstance(guard_instructions, list)
                    or not all(isinstance(item, dict) for item in guard_instructions)
                ):
                    continue
                referenced = self._has_incoming_references(
                    binary, cave_address, cave_address + run_size, _ARMNT_INSTRUCTION_SIZE_BYTES
                )
                if (
                    len(instructions) == run_size // _ARMNT_INSTRUCTION_SIZE_BYTES
                    and all(
                        item.get("reloc") is False
                        and item.get("opcode") == "nop"
                        and item.get("size") == _ARMNT_INSTRUCTION_SIZE_BYTES
                        for item in instructions
                    )
                    and len(guard_instructions) == 1
                    and guard_instructions[0].get("reloc") is False
                    and referenced is False
                ):
                    caves.append(CodeCave(cave_address, run_size, name, True))
        return caves

    def _find_arm32_macho_call_xrefs(self, binary: Any, plt_addr: int) -> list[dict[str, Any]]:
        """Recover verified A32 BL sites when radare2 omitted call xrefs."""
        sections = self._verified_arm32_macho_sections(binary)
        if sections is None:
            return []
        image_base, text, stubs = sections
        stub_offset = self._macho_arm32_file_offset(plt_addr, stubs, image_base)
        if (
            stub_offset is None
            or stubs["r2_address"] + stub_offset - stubs["file_offset"] != plt_addr
            or not self._macho_arm32_import_matches(binary, plt_addr, stub_offset, stubs, image_base)
        ):
            return []

        call_xrefs: list[dict[str, Any]] = []
        for offset in range(0, text["size"] - _ARM32_INSTRUCTION_SIZE_BYTES + 1, _ARM32_INSTRUCTION_SIZE_BYTES):
            call_site_vm = text["virtual_address"] + offset
            instruction_bytes = text["bytes"][offset : offset + _ARM32_INSTRUCTION_SIZE_BYTES]
            instruction = int.from_bytes(instruction_bytes, "little")
            if instruction & _ARM32_BRANCH_MASK != _ARM32_BL_OPCODE:
                continue
            target_vm = self._arm32_branch_target(call_site_vm, instruction)
            target_offset = (
                self._macho_arm32_file_offset(target_vm, stubs, image_base) if target_vm is not None else None
            )
            if target_offset != stub_offset:
                continue
            call_site = text["r2_address"] + offset
            if binary.read_bytes(call_site, _ARM32_INSTRUCTION_SIZE_BYTES) != instruction_bytes:
                continue
            try:
                decoded = binary.r2.cmdj(f"pdj 1 @ 0x{call_site:x}") or []
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                continue
            if not isinstance(decoded, list) or len(decoded) != 1 or not isinstance(decoded[0], dict):
                continue
            decoded_target = decoded[0].get("jump")
            if (
                isinstance(decoded_target, int)
                and self._macho_arm32_file_offset(decoded_target, stubs, image_base) != stub_offset
            ):
                continue
            if (
                len(decoded) == 1
                and decoded[0].get("size") == _ARM32_INSTRUCTION_SIZE_BYTES
                and decoded[0].get("type") == "call"
                and decoded[0].get("reloc") is False
            ):
                call_xrefs.append({"from": call_site, "type": "CALL", "_import_target": plt_addr})
        return call_xrefs

    @staticmethod
    def _macho_arm32_file_offset(address: Any, section: dict[str, Any], image_base: int) -> int | None:
        if not isinstance(address, int):
            return None
        file_offset = section["file_offset"]
        relative_address = section["virtual_address"] - image_base
        size = section["size"]
        offsets = {
            file_offset + address - base
            for base in (file_offset, relative_address, section["virtual_address"])
            if base <= address < base + size
        }
        return next(iter(offsets)) if len(offsets) == 1 else None

    @classmethod
    def _verified_arm32_macho_sections(  # noqa: PLR0911
        cls, binary: Any
    ) -> tuple[int, dict[str, Any], dict[str, Any]] | None:
        try:
            path = Path(binary.path)
            macho = MachOHandler(path)
            segments = [section for section in macho.get_segments() if section.get("name") == "__TEXT"]
            sections = macho.get_sections()
            r2_image = binary.r2.cmdj("ij")
            r2_base = int(r2_image["bin"]["baddr"])
            r2_sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError, KeyError):
            return None
        if len(segments) != 1:
            return None
        try:
            segment = segments[0]
            image_base = int(segment["virtual_address"]) - int(segment["file_offset"])
        except (KeyError, TypeError, ValueError):
            return None
        if image_base < 0 or r2_base not in {0, image_base}:
            return None
        text_meta = cls._macho_arm32_section_metadata(sections, "__text")
        stubs_meta = cls._macho_arm32_section_metadata(sections, "__stubs")
        if text_meta is None or stubs_meta is None:
            return None
        text = cls._verify_arm32_macho_section(
            binary,
            path,
            segment,
            section=text_meta,
            r2_sections=r2_sections,
            r2_base=r2_base,
            image_base=image_base,
        )
        stubs = cls._verify_arm32_macho_section(
            binary,
            path,
            segment,
            section=stubs_meta,
            r2_sections=r2_sections,
            r2_base=r2_base,
            image_base=image_base,
        )
        if text is None or stubs is None:
            return None
        return image_base, text, stubs

    @staticmethod
    def _macho_arm32_section_metadata(sections: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
        matches = [
            section for section in sections if section.get("name") == name and section.get("segment") == "__TEXT"
        ]
        return matches[0] if len(matches) == 1 else None

    @staticmethod
    def _verify_arm32_macho_section(  # noqa: PLR0911, PLR0913
        binary: Any,
        path: Path,
        segment: dict[str, Any],
        *,
        section: dict[str, Any],
        r2_sections: list[dict[str, Any]],
        r2_base: int,
        image_base: int,
    ) -> dict[str, Any] | None:
        try:
            virtual_address = int(section["virtual_address"])
            file_offset = int(section["file_offset"])
            size = int(section["file_size"])
            virtual_size = int(section["virtual_size"])
            segment_offset = int(segment["file_offset"])
            segment_address = int(segment["virtual_address"])
            segment_size = int(segment["file_size"])
        except (KeyError, TypeError, ValueError):
            return None
        if (
            size <= 0
            or size != virtual_size
            or virtual_address - segment_address != file_offset - segment_offset
            or file_offset < segment_offset
            or file_offset + size > segment_offset + segment_size
            or virtual_address < image_base
        ):
            return None
        try:
            with path.open("rb") as stream:
                stream.seek(file_offset)
                data = stream.read(size)
        except OSError:
            return None
        if len(data) != size:
            return None
        valid_addresses = {file_offset, virtual_address - image_base, virtual_address}
        matches = []
        for row in r2_sections:
            try:
                if (
                    str(row["name"]).lower().endswith(str(section["name"]).lower())
                    and int(row["paddr"]) == file_offset
                    and int(row["size"]) == size
                    and int(row["vsize"]) == virtual_size
                    and int(row["vaddr"]) in valid_addresses
                    and "x" in str(row.get("perm", "")).lower()
                ):
                    matches.append(row)
            except (KeyError, TypeError, ValueError):
                continue
        if len(matches) != 1:
            return None
        try:
            r2_address = int(matches[0]["vaddr"])
            expected_address = virtual_address if r2_base == image_base else virtual_address - image_base
            if r2_address != expected_address or binary.read_bytes(r2_address, size) != data:
                return None
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        return {
            "file_offset": file_offset,
            "size": size,
            "virtual_address": virtual_address,
            "r2_address": r2_address,
            "bytes": data,
        }

    @classmethod
    def _macho_arm32_import_matches(
        cls,
        binary: Any,
        plt_addr: int,
        stub_offset: int,
        stubs: dict[str, Any],
        image_base: int,
    ) -> bool:
        try:
            entries = binary.r2.cmdj("iij") or []
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        if not isinstance(entries, list):
            return False
        matches = []
        for entry in entries:
            if not isinstance(entry, dict):
                return False
            addresses = [entry.get(key) for key in ("plt", "vaddr", "addr")]
            mapped = {
                offset
                for address in addresses
                if (offset := cls._macho_arm32_file_offset(address, stubs, image_base)) is not None
            }
            if stub_offset in mapped:
                if len(mapped) != 1 or stubs["r2_address"] + stub_offset - stubs["file_offset"] != plt_addr:
                    return False
                matches.append(entry)
        return len(matches) <= 1 and (not matches or bool(matches[0].get("name")))

    def _find_call_xrefs(self, binary: Any, plt_addr: int) -> list[dict[str, Any]]:  # noqa: PLR0912
        """
        Find cross-references to an import PLT address that are call instructions.

        Args:
            binary: Binary instance
            plt_addr: PLT address to find references to

        Returns:
            List of xref dicts with call-site addresses
        """
        call_xrefs: list[dict[str, Any]] = []
        arm64_target = self._is_arm64_target(binary)
        arm32_macho = self._is_arm32_macho_executable(binary)
        arm32_target = arm32_macho or self._is_elf_arm32_exec(binary)
        try:
            xrefs = binary.r2.cmdj(f"axtj @ {plt_addr}") or []
            if not isinstance(xrefs, list) or not all(isinstance(xref, dict) for xref in xrefs):
                xrefs = []
            for xref in xrefs:
                xref_addr = xref.get("from", 0)
                if not isinstance(xref_addr, int) or not xref_addr:
                    continue
                if arm64_target:
                    instruction_bytes = binary.read_bytes(xref_addr, _ARM64_INSTRUCTION_SIZE_BYTES)
                    if not instruction_bytes or len(instruction_bytes) != _ARM64_INSTRUCTION_SIZE_BYTES:
                        continue
                    instruction = int.from_bytes(instruction_bytes, "little")
                    if (
                        instruction & _ARM64_BRANCH_MASK == _ARM64_BL_OPCODE
                        and self._arm64_branch_target(xref_addr, instruction) == plt_addr
                    ):
                        call_xrefs.append({**xref, "_import_target": plt_addr})
                elif arm32_target:
                    instruction_bytes = binary.read_bytes(xref_addr, _ARM32_INSTRUCTION_SIZE_BYTES)
                    if len(instruction_bytes) != _ARM32_INSTRUCTION_SIZE_BYTES:
                        continue
                    instruction = int.from_bytes(instruction_bytes, "little")
                    if (
                        instruction & _ARM32_CONDITION_MASK == _ARM32_CONDITION_AL
                        and instruction & _ARM32_BRANCH_MASK == _ARM32_BL_OPCODE
                        and self._arm32_branch_target(xref_addr, instruction) == plt_addr
                    ):
                        decoded = binary.r2.cmdj(f"pdj 1 @ 0x{xref_addr:x}") or []
                        if (
                            isinstance(decoded, list)
                            and len(decoded) == 1
                            and isinstance(decoded[0], dict)
                            and decoded[0].get("reloc") is False
                        ):
                            call_xrefs.append({**xref, "_import_target": plt_addr})
                elif self._is_armnt_target(binary):
                    instruction_bytes = binary.read_bytes(xref_addr, 4)
                    if self._thumb_wide_branch_target(xref_addr, instruction_bytes, link=True) == plt_addr:
                        call_xrefs.append({**xref, "_import_target": plt_addr})
                else:
                    instruction_bytes = binary.read_bytes(xref_addr, _RELATIVE_CALL_SIZE_BYTES)
                    if (
                        instruction_bytes
                        and instruction_bytes[0] == _X86_CALL_OPCODE
                        and self._x86_relative_branch_target(xref_addr, instruction_bytes) == plt_addr
                    ):
                        call_xrefs.append(xref)
        except Exception as e:
            call_xrefs.clear()
            logger.debug(f"Failed to get xrefs for 0x{plt_addr:x}: {e}")
        if arm32_macho and not call_xrefs:
            call_xrefs = self._find_arm32_macho_call_xrefs(binary, plt_addr)
        return call_xrefs

    def _patch_call_sites(  # noqa: PLR0911
        self,
        binary: Any,
        call_xrefs: list[dict[str, Any]],
        stub_addr: int,
    ) -> int:
        """
        Patch call-site xrefs to redirect through the stub.

        Args:
            binary: Binary instance
            call_xrefs: List of call-instruction xrefs
            stub_addr: Address of the jump stub in the cave

        Returns:
            Number of call sites successfully patched
        """
        if self._is_arm64_target(binary):
            return self._patch_arm64_call_sites(binary, call_xrefs, stub_addr)
        if self._is_arm32_macho_executable(binary):
            return self._patch_arm32_call_sites(binary, call_xrefs, stub_addr)
        if self._is_elf_arm32_exec(binary):
            return self._patch_arm32_call_sites(binary, call_xrefs, stub_addr)
        if self._is_armnt_target(binary):
            return self._patch_armnt_call_sites(binary, call_xrefs, stub_addr)
        replacements: list[tuple[int, bytes, bytes]] = []
        for xref in call_xrefs:
            call_site = xref.get("from", 0)
            if not call_site:
                return 0
            try:
                original_bytes = binary.read_bytes(call_site, _RELATIVE_CALL_SIZE_BYTES)
            except Exception:
                return 0
            if len(original_bytes) != _RELATIVE_CALL_SIZE_BYTES or original_bytes[0] != _X86_CALL_OPCODE:
                return 0
            new_rel32 = stub_addr - (call_site + _RELATIVE_CALL_SIZE_BYTES)
            if new_rel32 < _SIGNED_32_MIN or new_rel32 > _SIGNED_32_MAX:
                logger.debug(f"Offset out of range for call at 0x{call_site:x} -> stub 0x{stub_addr:x}")
                return 0
            patched_call = b"\xe8" + new_rel32.to_bytes(4, "little", signed=True)
            replacements.append((call_site, original_bytes, patched_call))

        patched = self._write_import_replacements(binary, replacements, "call-site")
        if patched:
            for call_site, _original_bytes, _patched_call in replacements:
                logger.debug(f"Patched call at 0x{call_site:x} -> stub 0x{stub_addr:x}")
        return patched

    @staticmethod
    def _restore_import_bytes(binary: Any, writes: list[tuple[int, bytes]], label: str) -> None:
        """Restore attempted writes and verify every byte, even after one restore fails."""
        failures: list[tuple[int, Exception | None]] = []
        for address, original_bytes in reversed(writes):
            try:
                binary.write_bytes(address, original_bytes)
                verified = binary.read_bytes(address, len(original_bytes)) == original_bytes
            except Exception as rollback_cause:
                failures.append((address, rollback_cause))
                continue
            if not verified:
                failures.append((address, None))
        if failures:
            failed_addresses = ", ".join(f"0x{address:x}" for address, _ in failures)
            cause = next((error for _, error in failures if error is not None), None)
            rollback_error = MutationRollbackError(
                f"Import obfuscation could not verify {label} rollback at {failed_addresses}"
            )
            if cause is not None:
                raise rollback_error from cause
            raise rollback_error

    @classmethod
    def _write_import_replacements(cls, binary: Any, replacements: list[tuple[int, bytes, bytes]], label: str) -> int:
        """Apply preflighted writes as one verified transaction."""
        attempted: list[tuple[int, bytes]] = []
        for address, original, replacement in replacements:
            attempted.append((address, original))
            try:
                written = binary.write_bytes(address, replacement)
                verified = binary.read_bytes(address, len(replacement)) == replacement
            except Exception:
                written = False
                verified = False
            if not written or not verified:
                cls._restore_import_bytes(binary, attempted, f"{label} rollback")
                return 0
        return len(attempted)

    def _patch_arm32_call_sites(self, binary: Any, call_xrefs: list[dict[str, Any]], stub_addr: int) -> int:
        """Patch only validated A32 BL instructions, rolling back partial writes."""
        replacements: list[tuple[int, bytes, bytes]] = []
        for xref in call_xrefs:
            call_site = xref.get("from", 0)
            try:
                original = binary.read_bytes(call_site, _ARM32_INSTRUCTION_SIZE_BYTES) if call_site else b""
            except Exception:
                return 0
            if len(original) != _ARM32_INSTRUCTION_SIZE_BYTES:
                return 0
            instruction = int.from_bytes(original, "little")
            original_target = self._arm32_branch_target(call_site, instruction)
            if (
                instruction & _ARM32_CONDITION_MASK != _ARM32_CONDITION_AL
                or instruction & _ARM32_BRANCH_MASK != _ARM32_BL_OPCODE
                or original_target is None
                or original_target != xref.get("_import_target")
            ):
                return 0
            replacement = self._encode_arm32_branch(call_site, stub_addr, link=True)
            if replacement is None:
                return 0
            replacements.append((call_site, original, replacement))
        return self._write_import_replacements(binary, replacements, "A32 call-site")

    def _patch_armnt_call_sites(self, binary: Any, call_xrefs: list[dict[str, Any]], stub_addr: int) -> int:
        """Patch only verified Thumb BL instructions, rolling back partial writes."""
        replacements: list[tuple[int, bytes, bytes]] = []
        for xref in call_xrefs:
            call_site = xref.get("from", 0)
            try:
                original = binary.read_bytes(call_site, 4) if call_site else b""
            except Exception:
                return 0
            original_target = self._thumb_wide_branch_target(call_site, original, link=True)
            expected_target = xref.get("_import_target")
            if original_target is None or (expected_target is not None and original_target != expected_target):
                return 0
            replacement = self._encode_thumb_wide_branch(call_site, stub_addr, link=True)
            if replacement is None:
                return 0
            replacements.append((call_site, original, replacement))
        return self._write_import_replacements(binary, replacements, "Thumb call-site")

    def _patch_arm64_call_sites(self, binary: Any, call_xrefs: list[dict[str, Any]], stub_addr: int) -> int:
        """Patch AArch64 call references atomically after validating every BL."""
        replacements: list[tuple[int, bytes, bytes]] = []
        for xref in call_xrefs:
            call_site = xref.get("from", 0)
            try:
                original_bytes = binary.read_bytes(call_site, _ARM64_INSTRUCTION_SIZE_BYTES) if call_site else b""
            except Exception:
                return 0
            if len(original_bytes) != _ARM64_INSTRUCTION_SIZE_BYTES:
                return 0
            original = int.from_bytes(original_bytes, "little")
            if original & _ARM64_BRANCH_MASK != _ARM64_BL_OPCODE:
                return 0
            expected_target = xref.get("_import_target")
            if expected_target is not None and self._arm64_branch_target(call_site, original) != expected_target:
                return 0
            patched_call = self._encode_arm64_branch(call_site, stub_addr, link=True)
            if self._arm64_branch_target(call_site, original) is None or patched_call is None:
                return 0
            replacements.append((call_site, original_bytes, patched_call))
        return self._write_import_replacements(binary, replacements, "AArch64 call-site")

    @staticmethod
    def _allocate_stub(
        binary: Any, caves: list[CodeCave], cave_index: int, stub_bytes: bytes
    ) -> tuple[int | None, int, bytes]:
        if cave_index >= len(caves):
            return None, cave_index, b""
        cave = caves[cave_index]
        if cave.size < len(stub_bytes):
            return None, cave_index + 1, b""
        stub_address = cave.address
        try:
            original_bytes = binary.read_bytes(stub_address, len(stub_bytes))
        except Exception:
            return None, cave_index + 1, b""
        if len(original_bytes) != len(stub_bytes):
            return None, cave_index + 1, b""
        try:
            written = binary.write_bytes(stub_address, stub_bytes)
            verified = binary.read_bytes(stub_address, len(stub_bytes)) == stub_bytes
        except Exception:
            written = False
            verified = False
        if not written or not verified:
            ImportTableObfuscationPass._restore_import_bytes(binary, [(stub_address, original_bytes)], "stub")
            logger.debug(f"Failed to write stub at 0x{stub_address:x}")
            return None, cave_index + 1, b""
        cave.address += len(stub_bytes)
        cave.size -= len(stub_bytes)
        return stub_address, cave_index, original_bytes

    @staticmethod
    def _allocate_elf_arm32_stub(
        binary: Any, caves: list[CodeCave], cave_index: int, stub_bytes: bytes
    ) -> tuple[int | None, int, bytes]:
        while cave_index < len(caves):
            cave = caves[cave_index]
            if cave.size < len(stub_bytes):
                cave_index += 1
                continue
            try:
                original = binary.read_bytes(cave.address, len(stub_bytes))
            except Exception:
                return None, cave_index + 1, b""
            if len(original) != len(stub_bytes):
                return None, cave_index + 1, b""
            try:
                written = binary.write_bytes(cave.address, stub_bytes)
                verified = binary.read_bytes(cave.address, len(stub_bytes)) == stub_bytes
            except Exception:
                written = False
                verified = False
            if not written or not verified:
                ImportTableObfuscationPass._restore_import_bytes(
                    binary, [(cave.address, original)], "ELF ARM32 stub rollback"
                )
                return None, cave_index + 1, b""
            stub_address = cave.address
            cave.address += len(stub_bytes)
            cave.size -= len(stub_bytes)
            return stub_address, cave_index, original
        return None, cave_index, b""

    def _prepare_import_stub(
        self,
        binary: Any,
        target_address: int,
        caves: list[CodeCave],
        cave_index: int,
    ) -> tuple[bytes | None, int | None, int, bool, bytes]:
        if cave_index >= len(caves):
            return None, None, cave_index, True, b""
        stub_address = caves[cave_index].address
        if self._is_arm32_macho_executable(binary) or self._is_elf_arm32_exec(binary):
            stub_bytes = self._encode_arm32_branch(stub_address, target_address, link=False)
        elif self._is_armnt_target(binary):
            stub_bytes = self._generate_jump_stub_armnt(target_address, stub_address)
        elif self._is_arm64_target(binary):
            stub_bytes = self._generate_jump_stub_arm64(target_address, stub_address)
        else:
            stub_bytes = self._generate_jump_stub_x86_64(binary, target_address, stub_address)
        if stub_bytes is None:
            return None, None, cave_index, False, b""
        if self._is_elf_arm32_exec(binary):
            allocated_address, next_cave_index, original_stub = self._allocate_elf_arm32_stub(
                binary, caves, cave_index, stub_bytes
            )
        else:
            allocated_address, next_cave_index, original_stub = self._allocate_stub(
                binary, caves, cave_index, stub_bytes
            )
        if allocated_address is None:
            return None, None, next_cave_index, True, b""
        return stub_bytes, allocated_address, next_cave_index, False, original_stub

    def _import_call_site_size(self, binary: Any) -> int:
        if (
            self._is_arm64_target(binary)
            or self._is_arm32_macho_executable(binary)
            or self._is_elf_arm32_exec(binary)
            or self._is_armnt_target(binary)
        ):
            return _ARM64_INSTRUCTION_SIZE_BYTES
        return _RELATIVE_CALL_SIZE_BYTES

    @staticmethod
    def _snapshot_import_call_sites(
        binary: Any,
        call_xrefs: list[dict[str, Any]],
        size: int,
    ) -> list[tuple[int, bytes]] | None:
        """Capture unique call-site bytes before an import mutation starts."""
        snapshots: list[tuple[int, bytes]] = []
        seen_addresses: set[int] = set()
        for xref in call_xrefs:
            address = xref.get("from", 0)
            if not address or address in seen_addresses:
                continue
            try:
                original = binary.read_bytes(address, size)
            except Exception:
                return None
            if len(original) != size:
                return None
            seen_addresses.add(address)
            snapshots.append((address, original))
        return snapshots

    @staticmethod
    def _restore_import_caves(caves: list[CodeCave], states: list[tuple[int, int]]) -> None:
        for cave, (address, size) in zip(caves, states, strict=True):
            cave.address, cave.size = address, size

    def _validate_import_mutation(
        self,
        binary: Any,
        record: Any,
        rollback_writes: list[tuple[int, bytes]],
    ) -> bool:
        """Validate one import mutation and restore it if rejected or uncheckable."""
        if self._validation_manager is None:
            return True
        record_index = len(self._records) - 1
        try:
            outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
        except Exception as validation_error:
            try:
                self._restore_import_bytes(binary, rollback_writes, "validation exception")
            except MutationRollbackError as rollback_error:
                del self._records[record_index:]
                raise rollback_error from validation_error
            del self._records[record_index:]
            raise
        if outcome.passed:
            return True
        try:
            self._restore_import_bytes(binary, rollback_writes, "validation rejection")
        finally:
            del self._records[record_index:]
        return False

    def _obfuscate_import(  # noqa: PLR0911, PLR0912, PLR0915
        self,
        binary: Any,
        imported: dict[str, Any],
        caves: list[CodeCave],
        cave_index: int,
        binary_format: str,
    ) -> tuple[dict[str, Any] | None, int, bool]:
        name = imported.get("name", "")
        plt_address = imported.get("address", 0)
        if not name or not plt_address:
            return None, cave_index, False
        if self._has_elf_aarch64_exec_header(binary) and not self._valid_elf_aarch64_import(binary, imported):
            logger.debug("Skipping ELF AArch64 import without a supported PLT/JUMP_SLOT pair: %s", name)
            return None, cave_index, False
        if self._is_elf_arm32_exec(binary) and not self._valid_elf_arm32_import(binary, imported):
            logger.debug("Skipping ELF ARM32 import without a supported PLT/JUMP_SLOT pair: %s", name)
            return None, cave_index, False
        call_xrefs = self._find_call_xrefs(binary, plt_address)
        if not call_xrefs:
            logger.debug(f"No call xrefs for import {name} at 0x{plt_address:x}, skipping")
            return None, cave_index, False
        validation_baseline = None
        if self._validation_manager is not None:
            validation_baseline = self._validation_manager.capture_structural_baseline(binary, 0)
        call_site_size = self._import_call_site_size(binary)
        original_call_sites = self._snapshot_import_call_sites(binary, call_xrefs, call_site_size)
        if original_call_sites is None:
            logger.debug("Skipping import %s after call-site snapshot failed", name)
            return None, cave_index, False
        # A failed call-site transaction must restore the exact cave selected
        # by allocation, which may differ from the first candidate cave.
        initial_cave_index = cave_index
        cave_states = [(cave.address, cave.size) for cave in caves]
        stub_bytes, stub_address, allocated_cave_index, caves_exhausted, original_stub = self._prepare_import_stub(
            binary, plt_address, caves, cave_index
        )
        if caves_exhausted:
            return None, allocated_cave_index, True
        if stub_bytes is None or stub_address is None:
            logger.debug(f"Failed to generate jump stub for {name}")
            return None, allocated_cave_index, False
        try:
            patched = self._patch_call_sites(binary, call_xrefs, stub_address)
        except MutationRollbackError:
            try:
                self._restore_import_bytes(binary, [(stub_address, original_stub)], "stub")
            finally:
                self._restore_import_caves(caves, cave_states)
            raise
        except Exception as operation_error:
            try:
                self._restore_import_bytes(binary, [(stub_address, original_stub)], "stub")
            finally:
                self._restore_import_caves(caves, cave_states)
            logger.debug("Skipping import %s after call-site patch error: %s", name, operation_error)
            return None, initial_cave_index, False
        if patched == 0:
            self._restore_import_bytes(binary, [(stub_address, original_stub)], "stub")
            self._restore_import_caves(caves, cave_states)
            return None, initial_cave_index, False
        cave_index = allocated_cave_index
        entry = {
            "name": name,
            "original_address": plt_address,
            "stub_address": stub_address,
            "call_sites_patched": patched,
        }
        self._record_mutation(
            function_address=None,
            start_address=stub_address,
            end_address=stub_address + len(stub_bytes) - 1,
            original_bytes=original_stub,
            mutated_bytes=stub_bytes,
            original_disasm=f"import:{name}@0x{plt_address:x}",
            mutated_disasm=f"stub@0x{stub_address:x}->{patched} call sites",
            mutation_kind="import_obfuscation",
            metadata={
                "import_name": name,
                "plt_address": plt_address,
                "stub_address": stub_address,
                "call_sites_patched": patched,
                "format": binary_format,
                "structural_baseline": validation_baseline,
            },
        )
        if self._validation_manager is not None:
            record = self._records[-1]
            try:
                validation_passed = self._validate_import_mutation(
                    binary,
                    record,
                    [(stub_address, original_stub), *original_call_sites],
                )
            except Exception:
                self._restore_import_caves(caves, cave_states)
                raise
            if not validation_passed:
                self._restore_import_caves(caves, cave_states)
                return None, initial_cave_index, False
        logger.debug(f"Obfuscated import {name}: stub@0x{stub_address:x}, {patched} call sites patched")
        return entry, cave_index, False

    @staticmethod
    def _analyze_xrefs(binary: Any) -> None:
        try:
            binary.r2.cmd("aaa")
        except (OSError, RuntimeError) as error:
            logger.warning(
                "r2 'aaa' analysis failed before import obfuscation; xref-based rewriting may be incomplete: %s",
                error,
            )

    def apply(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0911, PLR0912, PLR0915
        """
        Apply import table obfuscation to the binary.

        Redirects import calls through jump stubs placed in code caves,
        making static analysis of imported functions more difficult.

        Args:
            binary: Binary to obfuscate

        Returns:
            Statistics dictionary
        """
        self._reset_random()
        logger.info("Applying import table obfuscation")

        binary_format = self._get_binary_format(binary)

        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, RuntimeError, TypeError):
            arch_info = {}
        if binary_format == "ELF" and self._is_elf_aarch64_arch(arch_info) and not self._is_elf_aarch64_exec(binary):
            logger.warning("ELF AArch64 import obfuscation requires a fixed-address ET_EXEC image")
            return {"mutations_applied": 0, "skipped": True, "reason": "unsupported ELF AArch64 layout"}
        if binary_format == "ELF" and self._is_elf_arm32_arch(arch_info) and not self._is_elf_arm32_exec(binary):
            logger.warning("ELF ARM32 import obfuscation requires a fixed-address ET_EXEC image")
            return {"mutations_applied": 0, "skipped": True, "reason": "unsupported ELF ARM32 layout"}

        if binary_format not in ("ELF", "PE", "Mach-O"):
            logger.warning(f"Import obfuscation not supported for {binary_format}")
            return {"mutations_applied": 0, "skipped": True, "reason": "unsupported format"}

        if binary_format == "PE":
            try:
                pe_header = read_pe_header(Path(binary.path)) or {}
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                pe_header = {}
            machine = pe_header.get("machine")
            reported_machine = str(arch_info.get("machine", "")).upper() if isinstance(arch_info, dict) else ""
            reported_arch = str(arch_info.get("arch", "")).upper() if isinstance(arch_info, dict) else ""
            reported_bits = arch_info.get("bits") if isinstance(arch_info, dict) else None
            if (machine == _PE_ARM64_MACHINE or reported_machine == "ARM64") and not self._is_arm64_pe(binary):
                logger.warning("Skipping PE ARM64 import obfuscation after architecture metadata mismatch")
                return {"mutations_applied": 0, "skipped": True, "reason": "unsupported architecture"}
            reported_armnt = reported_arch in {"ARM", "ARMNT"} and reported_bits == _ARMNT_BITS
            if (machine == _PE_ARMNT_MACHINE or reported_armnt) and not self._is_armnt_pe(binary):
                logger.warning("Skipping PE ARMNT import obfuscation after architecture metadata mismatch")
                return {"mutations_applied": 0, "skipped": True, "reason": "unsupported architecture"}

        if binary_format == "Mach-O" and not (
            self._is_x86_64_macho(binary)
            or self._is_x86_macho_executable(binary)
            or self._is_arm64_macho(binary)
            or self._is_arm32_macho_executable(binary)
        ):
            logger.warning("Import obfuscation does not support this Mach-O architecture or file type")
            return {"mutations_applied": 0, "skipped": True, "reason": "unsupported architecture"}

        imports = self._get_imports(binary, binary_format)

        elf_aarch64 = binary_format == "ELF" and self._is_elf_aarch64_exec(binary)
        if elf_aarch64:
            imports = [imp for imp in imports if self._valid_elf_aarch64_import(binary, imp)]
        elf_arm32 = binary_format == "ELF" and self._is_elf_arm32_exec(binary)
        if elf_arm32:
            imports = [imp for imp in imports if self._valid_elf_arm32_import(binary, imp)]

        if not imports:
            logger.info("No imports found to obfuscate")
            return {
                "mutations_applied": 0,
                "imports_found": 0,
                "format": binary_format,
            }

        selected = random.sample(imports, min(self.max_imports, len(imports)))

        # Find executable caves for stub placement
        x86_macho = binary_format == "Mach-O" and self._is_x86_macho(binary)
        arm64_macho = binary_format == "Mach-O" and self._is_arm64_macho(binary)
        arm32_macho = binary_format == "Mach-O" and self._is_arm32_macho_executable(binary)
        arm64_pe = binary_format == "PE" and self._is_arm64_pe(binary)
        armnt_pe = binary_format == "PE" and self._is_armnt_pe(binary)
        arm64_target = arm64_macho or arm64_pe or elf_aarch64
        cave_finder = CaveFinder(binary, min_size=16)
        if elf_aarch64 or elf_arm32:
            self._analyze_xrefs(binary)
        if arm64_macho:
            caves = self._find_arm64_macho_caves(binary)
        elif arm32_macho:
            caves = self._find_arm32_macho_caves(binary)
        elif x86_macho:
            caves = self._find_x86_macho_caves(binary)
        elif arm64_pe:
            caves = self._find_arm64_pe_caves(binary)
        elif armnt_pe:
            caves = self._find_armnt_pe_caves(binary)
        elif elf_aarch64:
            caves = self._find_elf_aarch64_caves(binary)
        elif elf_arm32:
            caves = self._find_elf_arm32_caves(binary)
        else:
            caves = cave_finder.find_caves()
        if armnt_pe:
            min_cave_size = _ARMNT_MIN_CAVE_SIZE_BYTES
        elif arm64_target:
            min_cave_size = _ARM64_INSTRUCTION_SIZE_BYTES
        elif elf_arm32:
            min_cave_size = _ARM32_INSTRUCTION_SIZE_BYTES
        else:
            min_cave_size = _MIN_EXECUTABLE_CAVE_SIZE_BYTES
        exec_caves = [c for c in caves if c.is_executable and c.size >= min_cave_size]

        if not exec_caves:
            logger.warning("No executable code caves found for import obfuscation")
            return {
                "mutations_applied": 0,
                "imports_found": len(imports),
                "imports_obfuscated": 0,
                "format": binary_format,
                "reason": "no_caves",
            }

        # Sort caves largest-first so we consume from the biggest one
        exec_caves.sort(key=lambda c: c.size, reverse=True)

        jump_table_entries: list[dict[str, Any]] = []

        logger.info(
            f"Import obfuscation: processing {len(imports)} imports, "
            f"selected {len(selected)}, caves available: {len(exec_caves)}"
        )

        if not (elf_aarch64 or elf_arm32):
            self._analyze_xrefs(binary)

        if self._session is not None:
            self._create_mutation_checkpoint("import_obfuscation")

        cave_idx = 0

        for imp in selected:
            if not random.chance(self.probability):
                continue

            entry, cave_idx, caves_exhausted = self._obfuscate_import(binary, imp, exec_caves, cave_idx, binary_format)
            if caves_exhausted:
                logger.warning("Ran out of code caves for import stubs")
                break
            if entry is not None:
                jump_table_entries.append(entry)

        imports_obfuscated = len(jump_table_entries)
        call_sites_patched = sum(int(entry["call_sites_patched"]) for entry in jump_table_entries)
        logger.info(
            f"Import obfuscation complete: {imports_obfuscated} imports obfuscated, "
            f"{call_sites_patched} call sites patched"
        )

        return {
            "mutations_applied": imports_obfuscated,
            "imports_found": len(imports),
            "imports_obfuscated": imports_obfuscated,
            "stubs_created": imports_obfuscated,
            "call_sites_patched": call_sites_patched,
            "jump_table_entries": len(jump_table_entries),
            "format": binary_format,
        }
