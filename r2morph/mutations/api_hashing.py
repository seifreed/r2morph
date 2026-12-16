"""
API Hashing - Import resolution by hash.

Resolves Windows API functions by hash instead of name,
evading static analysis of import tables and
making dynamic analysis harder.

This technique is commonly used in malware to:
- Hide APIs used (CreateFile, VirtualAlloc, etc.)
- Evade import table analysis
- Make static import enumeration useless

Hash resolution uses PEB walking to find kernel32.dll
and then walks export tables to resolve functions by hash.

Example:
    Original:    call [imp_CreateFileA]
    Hashed:      mov rax, 0x7D8A3F21  ; hash("CreateFileA")
                 call resolve_by_hash
                 call rax
"""

from __future__ import annotations

import logging
import struct
from itertools import pairwise
from typing import Any

from r2morph.mutations import api_hashing_hashes as _hashes
from r2morph.mutations.api_hashing_armnt_resolver import (
    assemble_pe_armnt_resolver as _assemble_pe_armnt_resolver,
)
from r2morph.mutations.api_hashing_elf_x64_dispatch import (
    build_elf_x64_hash_dispatcher as _build_elf_x64_hash_dispatcher,
)
from r2morph.mutations.api_hashing_resolvers import (
    assemble_pe_resolver_stub as _assemble_pe_resolver_stub,
)
from r2morph.mutations.api_hashing_resolvers import (
    generate_resolve_function as _generate_resolve_function,
)
from r2morph.mutations.api_hashing_resolvers import (
    generate_resolver_x64 as _generate_resolver_x64,
)
from r2morph.mutations.api_hashing_resolvers import (
    generate_resolver_x86 as _generate_resolver_x86,
)
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.platform.pe_relocations import disable_pe32_relocation_entry, find_pe32_relocation_entry
from r2morph.relocations.cave_finder import CaveFinder, CodeCave

logger = logging.getLogger(__name__)

_SIGNED_32_MIN = -(1 << 31)
_SIGNED_32_MAX = (1 << 31) - 1
_RELATIVE_CALL_SIZE = 5
_INDIRECT_IAT_CALL_SIZE = 6
_X86_RELATIVE_CALL_OPCODE = 0xE8
_X86_RELATIVE_JUMP_OPCODE = 0xE9
_I386_BITS = 32
_X86_64_BITS = 64
_ARM64_NOP = 0xD503201F
_ARM64_BITS = 64
_ARM64_INSTRUCTION_SIZE = 4
_ARM64_BRANCH_MASK = 0xFC000000
_ARM64_B = 0x14000000
_ARM64_BL = 0x94000000
_ARM64_STUB_SIZE = 12
_ARM64_THUNK_INSTRUCTION_COUNT = 3
_ARM64_RET = bytes.fromhex("c0035fd6")
_ARM64_MAX_CAVE_SIZE = 256
_PE_ARMNT_MACHINE = 0x1C4
_ARMNT_MAX_CAVE_SIZE = 512
_ARMNT_ASSEMBLER_ALIGNMENT_MARGIN = 4
_ARMNT_NOP = b"\x00\xbf"
_ARMNT_RETURN = b"\x70\x47"
_ARMNT_MIN_CAVE_SIZE = 12
_ARMNT_THUNK_INSTRUCTION_COUNT = 3
_ARMNT_BRANCH_SIZE = 4
_ARMNT_BRANCH_MASK = 0xF800
_ARMNT_B_OPCODE = 0xE000
_ARMNT_BL_FIRST_OPCODE = 0xF000
_ARMNT_BL_SECOND_MASK = 0xD000
_PE_ARM64_MACHINE = 0xAA64
_PE_I386_MACHINE = 0x14C
_PE_AMD64_MACHINE = 0x8664
_PE_IMAGE_RVA_MAX = 0xFFFFFFFF
_PE_IAT_SCAN_MAX_FUNCTIONS = 512
_PE_IAT_SCAN_MAX_FUNCTION_BYTES = 0x10000
_PE_IAT_SCAN_MAX_TOTAL_BYTES = 0x200000
_PE_IAT_SCAN_MAX_INSTRUCTIONS = 50000
_PE_X64_CAVE_MAX_SIZE = 0x10000
_PE_X64_REL32_BRANCH_SIZE = 5
_PE_X64_BRANCH_OPCODE = 0xE9
_PE_X64_NOP = 0x90
_PE_X64_RET = 0xC3
_IMAGE_FILE_DLL = 0x2000
_ELF_AARCH64_MACHINE = 183
_ELF_AARCH64_JUMP_SLOT = 1026
_ELF64_HEADER_SIZE = 64
_ELF64_PROGRAM_HEADER_SIZE = 56
_ELF32_HEADER_SIZE = 52
_ELF32_PROGRAM_HEADER_SIZE = 32
_ELF_ARM_MACHINE = 40
_ELF_ARM_JUMP_SLOT = 22
_ELF_ET_EXEC = 2
_ELF_ET_DYN = 3
_ELF_X86_64_MACHINE = 62
_ELF_ARM32_INSTRUCTION_SIZE = 4
_ELF_ARM32_MIN_IMPORTS = 2
_ARM32_ADD_OPCODE = 4
_ARM32_IP_REGISTER = 12
_ARM32_PC_REGISTER = 15
_MACHO_ARM32_EXECUTE = 2
_MACHO_ARM32_NOP = 0xE320F000
_MACHO_ARM32_BRANCH_MASK = 0x0E000000
_MACHO_ARM32_BRANCH_OPCODE = 0x0A000000
_MACHO_ARM32_STUB_SIZE = 12
_MACHO_ARM32_MAX_CAVE_SIZE = 1024
_MACHO32_HEADER_SIZE = 28
_MACHO32_LOAD_COMMAND_SIZE = 8
_MACHO32_SEGMENT_COMMAND = 1
_MACHO32_SEGMENT_HEADER_SIZE = 56
_MACHO32_SECTION_SIZE = 68
_ARM32_BITS = 32
_ARM32_BRANCH_CONDITION_MASK = 0xF0000000
_ARM32_CONDITION_AL = 0xE0000000
_ARM32_IMPORT_STUB_LOAD_IP = 0xE59FC000
_ARM32_IMPORT_STUB_LOAD_PC = 0xE59CF000
_ARM32_STUB_SECTION_TYPE = 0x8
_ARM32_LAZY_POINTER_SECTION_TYPE = 0x7
_ARM32_WORD_SIZE = 4
_ARM32_BRANCH_LINK_BIT = 0x01000000
_ARM32_LITERAL_MAX_DISPLACEMENT = 0xFFF
_ARM32_BNE_CONDITION = 0x1
_ARM32_STUB_IMPORT_COUNT = 2
_ARM32_CONDITIONAL_BRANCH_SKIP_BYTES = 12
_ARM32_CMP_R12_R4 = 0xE15C0004
_ARM32_PUSH_R4 = 0xE92D0010
_ARM32_POP_R4 = 0xE8BD0010
_ARM32_UDF = 0xE7F000F0
_ARM32_UNCONDITIONAL_BRANCH_MASK = 0xFF000000
_ARM32_UNCONDITIONAL_BRANCH = 0xEA000000

COMMON_WINDOWS_APIS = _hashes.COMMON_WINDOWS_APIS
COMMON_LINUX_APIS = _hashes.COMMON_LINUX_APIS
HASH_ALGORITHMS = _hashes.HASH_ALGORITHMS
hash_ror13 = _hashes.hash_ror13
hash_ror7 = _hashes.hash_ror7
hash_djb2 = _hashes.hash_djb2
hash_fnv1a = _hashes.hash_fnv1a
hash_crc32 = _hashes.hash_crc32
ror32 = _hashes.ror32
rol32 = _hashes.rol32


def generate_resolver_x64(hash_value: int, dll_name: str = "kernel32.dll") -> str:
    return _generate_resolver_x64(hash_value, dll_name)


def generate_resolver_x86(hash_value: int, dll_name: str = "kernel32.dll") -> str:
    return _generate_resolver_x86(hash_value, dll_name)


def generate_resolve_function(arch: str = "x64") -> str:
    return _generate_resolve_function(arch)


def _parse_xref_target(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        return None
    try:
        return int(value, 0)
    except ValueError:
        return None


class APIHashingPass(MutationPass):
    """
    Mutation pass that hashes API names and applies target-specific import stubs.

    Stub behavior depends on the binary format and architecture. The ELF
    x86-64 path records a hash marker before transferring through the original
    PLT entry; it does not hide the imported name or resolve the API by hash.
    See the pass maturity contract for the verified behavior of each target.
    """

    APIS_TO_HASH = COMMON_WINDOWS_APIS + COMMON_LINUX_APIS

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="APIHashing", config=config)
        self.hash_algorithm = self.config.get("hash_algorithm", "ror13")
        self.arch = self.config.get("arch", "x64")
        self.include_resolver = self.config.get("include_resolver", True)
        self.api_list = self.config.get("api_list", self.APIS_TO_HASH)
        self.generate_stubs = self.config.get("generate_stubs", True)
        self.set_support(
            formats=("ELF", "Mach-O", "PE"),
            architectures=("x86_64", "x86", "arm", "arm64"),
            validators=("structural",),
            stability="stable",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("ELF", "arm64"),
                ("ELF", "arm"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "x86"),
                ("Mach-O", "arm64"),
                ("Mach-O", "arm"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("PE", "arm"),
                ("PE", "arm64"),
            ),
            notes=(
                "builds API hashes and applies target-specific import stubs",
                "ELF x86-64 preserves the original PLT target and imported name",
                "supports ROR13, ROR7, DJB2, FNV1a, CRC32",
                (
                    "Mach-O i386 support requires a recognized import stub, direct rel32 CALL references, "
                    "and a reachable executable cave"
                ),
                "PE x86/x86_64 support requires a verified import jump thunk",
                "PE ARMNT Thumb support is limited to direct BL calls and branch-over .text NOP caves",
                "Mach-O arm64 support is limited to unreachable, unreferenced __text NOP sleds",
                "PE ARM64 support is limited to direct BL calls through verified import thunks",
                "PE ARM64 mutation requires guarded .text NOP caves",
                "Mach-O ARM32/A32 is limited to hash dispatch among verified imports in guarded __text caves",
                "ELF AArch64 support is limited to verified JUMP_SLOT imports and guarded .text NOP caves",
                "ELF32 ARM support is limited to ET_EXEC A32 JUMP_SLOT imports and guarded executable .text caves",
            ),
        )

    def _hash_api(self, api_name: str) -> int:
        """Hash an API name using the configured algorithm."""
        algo = HASH_ALGORITHMS.get(self.hash_algorithm, hash_ror13)
        return algo(api_name)

    def _find_imports(self, binary: Any) -> list[dict[str, Any]]:  # noqa: PLR0912, PLR0915
        """Find import entries in the binary."""
        imports: list[dict[str, Any]] = []

        try:
            r2 = binary.r2
            if r2 is None:
                return imports

            binary_info = (r2.cmdj("ij") or {}).get("bin") or {}
            binary_type = binary_info.get("bintype")
            elf_aarch64 = self._is_elf_aarch64(binary, binary_info)
            elf_arm32_slice = self._is_elf_arm32_slice(binary, binary_info)
            elf_arm32 = self._is_elf_arm32(binary, binary_info)
            if elf_arm32_slice and not elf_arm32:
                return imports
            pe_header = read_pe_header(binary.path) if binary_type == "pe" else None
            import_data = r2.cmdj("iij") or []
            elf_jump_slots: dict[str, list[dict[str, Any]]] = {}
            if elf_aarch64:
                for relocation in r2.cmdj("irj") or []:
                    if relocation.get("ntype") == _ELF_AARCH64_JUMP_SLOT and relocation.get("name"):
                        elf_jump_slots.setdefault(str(relocation["name"]), []).append(relocation)
            elf_arm32_jump_slots: dict[str, list[dict[str, Any]]] = {}
            if elf_arm32:
                for relocation in r2.cmdj("irj") or []:
                    if relocation.get("ntype") == _ELF_ARM_JUMP_SLOT and relocation.get("name"):
                        elf_arm32_jump_slots.setdefault(str(relocation["name"]), []).append(relocation)

            for imp in import_data:
                name = imp.get("name", "")
                addr = imp.get("plt", imp.get("addr", 0))
                xref_addresses = [addr]
                pe_fallback_verified = None
                pe_fallback_is_iat = False
                pe_x86_verified_iat_jump = False
                pe_verified_call_sites: list[int] = []
                if elf_aarch64:
                    # A symbol name alone is not enough: only accept one well-formed
                    # AArch64 JUMP_SLOT whose PLT and GOT slot are inside loaded sections.
                    relocs = elf_jump_slots.get(name, [])
                    if len(relocs) != 1 or not self._elf_aarch64_import_in_bounds(binary, addr, relocs[0]):
                        continue
                if elf_arm32:
                    relocs = elf_arm32_jump_slots.get(name, [])
                    if len(relocs) != 1 or not self._elf_arm32_import_in_bounds(binary, addr, relocs[0]):
                        continue
                if binary_type == "pe" and addr and self._hash_known_api(name) is not None:
                    iat_address = addr
                    machine = (pe_header or {}).get("machine")
                    if machine == _PE_ARMNT_MACHINE:
                        image_base = int((pe_header or {}).get("image_base", 0))
                        iat_addresses = {iat_address, image_base + iat_address}
                        addr = self._armnt_import_thunk(r2, iat_addresses, image_base) or iat_address
                        pe_fallback_verified = addr != iat_address
                    elif machine == _PE_ARM64_MACHINE:
                        addr = self._resolve_pe_arm64_import_thunk(r2, iat_address) or iat_address
                    else:
                        addr = self._resolve_pe_import_thunk(binary, name, iat_address, pe_header)
                        if machine == _PE_I386_MACHINE and addr == iat_address:
                            resolved = self._find_pe_x86_iat_jump_thunk(
                                binary,
                                {iat_address, int((pe_header or {}).get("image_base", 0)) + iat_address},
                                image_base=int((pe_header or {}).get("image_base", 0)),
                            )
                            if resolved is not None:
                                resolved_thunk, pe_verified_call_sites = resolved
                                if resolved_thunk is not None:
                                    addr = resolved_thunk
                                    xref_addresses = [addr]
                                    pe_x86_verified_iat_jump = True
                    if addr != iat_address and addr not in xref_addresses:
                        xref_addresses.insert(0, addr)
                    if machine == _PE_AMD64_MACHINE and addr == iat_address:
                        image_base = int((pe_header or {}).get("image_base", 0))
                        iat_addresses = {iat_address, image_base + iat_address}
                        instructions = r2.cmdj(f"pdj 1 @ 0x{addr:x}") or []
                        if self._indirect_jump_target(instructions) in iat_addresses:
                            pe_fallback_verified = True
                        else:
                            pe_fallback_is_iat = self._has_verified_pe_iat_callsite(binary, iat_addresses, is_x64=True)
                            pe_fallback_verified = pe_fallback_is_iat
                    elif machine == _PE_I386_MACHINE and addr == iat_address:
                        image_base = int((pe_header or {}).get("image_base", 0))
                        iat_addresses = {iat_address, image_base + iat_address}
                        instructions = r2.cmdj(f"pdj 1 @ 0x{addr:x}") or []
                        pe_fallback_verified = self._indirect_jump_target(instructions) in iat_addresses
                        if not pe_fallback_verified:
                            pe_fallback_is_iat = self._has_verified_pe_iat_callsite(binary, iat_addresses, is_x64=False)
                            pe_fallback_verified = pe_fallback_is_iat
                    elif machine == _PE_I386_MACHINE and pe_x86_verified_iat_jump:
                        pe_fallback_verified = True
                    elif machine in {_PE_AMD64_MACHINE, _PE_I386_MACHINE}:
                        image_base = int((pe_header or {}).get("image_base", 0))
                        iat_addresses = {iat_address, image_base + iat_address}
                        instructions = r2.cmdj(f"pdj 1 @ 0x{addr:x}") or []
                        pe_fallback_verified = self._indirect_jump_target(instructions) in iat_addresses
                if name and addr:
                    imported = {
                        "name": name,
                        "address": addr,
                        "type": imp.get("type", "UNKNOWN"),
                        "dll": imp.get("libname", "unknown"),
                    }
                    if binary_type == "pe":
                        imported["xref_addresses"] = xref_addresses
                        if pe_verified_call_sites:
                            imported["pe_verified_call_sites"] = pe_verified_call_sites
                        if pe_fallback_verified is not None:
                            imported["pe_fallback_verified"] = pe_fallback_verified
                            imported["pe_fallback_is_iat"] = pe_fallback_is_iat
                    imports.append(imported)

        except Exception as e:
            logger.debug(f"Failed to get imports: {e}")

        return imports

    @staticmethod
    def _is_elf_aarch64(binary: Any, binary_info: dict[str, Any] | None = None) -> bool:
        """Require a bounded, little-endian ELF64 AArch64 executable image."""
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return False
        try:
            info = binary_info or (r2.cmdj("ij") or {}).get("bin") or {}
            with binary.path.open("rb") as stream:
                header = stream.read(_ELF64_HEADER_SIZE)
        except (AttributeError, OSError, TypeError, ValueError, BrokenPipeError, RuntimeError):
            return False
        return (
            info.get("bintype") == "elf"
            and info.get("bits") == _ARM64_BITS
            and info.get("endian") == "little"
            and len(header) == _ELF64_HEADER_SIZE
            and header[:4] == b"\x7fELF"
            and header[4:6] == b"\x02\x01"
            and int.from_bytes(header[16:18], "little") in {2, 3}
            and int.from_bytes(header[18:20], "little") == _ELF_AARCH64_MACHINE
        )

    @staticmethod
    def _is_elf_x86_64(binary: Any) -> bool:
        """Require a little-endian ELF64 x86-64 image for runtime hash dispatch."""
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return False
        try:
            info = (r2.cmdj("ij") or {}).get("bin") or {}
            with binary.path.open("rb") as stream:
                header = stream.read(64)
        except (AttributeError, OSError, TypeError, ValueError, BrokenPipeError, RuntimeError):
            return False
        return (
            info.get("bintype") == "elf"
            and info.get("bits") == _X86_64_BITS
            and len(header) == _ELF64_HEADER_SIZE
            and header[:6] == b"\x7fELF\x02\x01"
            and int.from_bytes(header[16:18], "little") in {_ELF_ET_EXEC, _ELF_ET_DYN}
            and int.from_bytes(header[18:20], "little") == _ELF_X86_64_MACHINE
        )

    @staticmethod
    def _is_elf_arm32(binary: Any, binary_info: dict[str, Any] | None = None) -> bool:
        """Accept little-endian ELF32 ARM ET_EXEC images with a fixed base for absolute PLT literals."""
        return (
            APIHashingPass._is_elf_arm32_slice(binary, binary_info)
            and APIHashingPass._elf_arm32_type(binary) == _ELF_ET_EXEC
        )

    @staticmethod
    def _is_elf_arm32_slice(binary: Any, binary_info: dict[str, Any] | None = None) -> bool:
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return False
        try:
            info = binary_info or (r2.cmdj("ij") or {}).get("bin") or {}
            with binary.path.open("rb") as stream:
                header = stream.read(_ELF32_HEADER_SIZE)
        except (AttributeError, OSError, TypeError, ValueError, BrokenPipeError, RuntimeError):
            return False
        return (
            info.get("bintype") == "elf"
            and info.get("bits") == _ARM32_BITS
            and info.get("endian") == "little"
            and len(header) == _ELF32_HEADER_SIZE
            and header[:6] == b"\x7fELF\x01\x01"
            and int.from_bytes(header[18:20], "little") == _ELF_ARM_MACHINE
        )

    @staticmethod
    def _elf_arm32_type(binary: Any) -> int | None:
        try:
            with binary.path.open("rb") as stream:
                header = stream.read(_ELF32_HEADER_SIZE)
            if len(header) != _ELF32_HEADER_SIZE or header[:6] != b"\x7fELF\x01\x01":
                return None
            return int.from_bytes(header[16:18], "little")
        except (AttributeError, OSError, TypeError, ValueError):
            return None

    @staticmethod
    def _elf_arm32_load_segments(binary: Any) -> list[tuple[int, int, int]]:
        try:
            path = binary.path
            file_size = path.stat().st_size
            with path.open("rb") as stream:
                header = stream.read(_ELF32_HEADER_SIZE)
                if (
                    len(header) != _ELF32_HEADER_SIZE
                    or header[:6] != b"\x7fELF\x01\x01"
                    or int.from_bytes(header[18:20], "little") != _ELF_ARM_MACHINE
                ):
                    return []
                phoff = int.from_bytes(header[28:32], "little")
                phentsize = int.from_bytes(header[42:44], "little")
                phnum = int.from_bytes(header[44:46], "little")
                if (
                    phentsize != _ELF32_PROGRAM_HEADER_SIZE
                    or phoff < _ELF32_HEADER_SIZE
                    or phnum == 0
                    or phoff + phentsize * phnum > file_size
                ):
                    return []
                stream.seek(phoff)
                table = stream.read(phentsize * phnum)
        except (AttributeError, OSError, TypeError, ValueError):
            return []
        if len(table) != phentsize * phnum:
            return []
        segments = []
        for index in range(phnum):
            offset = index * phentsize
            p_type, p_offset, vaddr, _, filesz, memsz, flags, _ = struct.unpack_from("<IIIIIIII", table, offset)
            if p_type == 1 and memsz and filesz <= memsz and p_offset + filesz <= file_size and vaddr + memsz < 1 << 32:
                segments.append((vaddr, vaddr + memsz, flags))
        return segments

    @staticmethod
    def _elf_arm32_in_load_segment(
        segments: list[tuple[int, int, int]],
        address: int,
        size: int,
        *,
        executable: bool = False,
        writable: bool = False,
    ) -> bool:
        if address < 0 or size <= 0 or address + size >= 1 << 32:
            return False
        return any(
            start <= address
            and address + size <= end
            and bool(flags & 1) == executable
            and (not writable or bool(flags & 2))
            for start, end, flags in segments
        )

    @staticmethod
    def _elf_arm32_normalized_load_segments(binary: Any) -> list[tuple[int, int, int]]:
        segments = APIHashingPass._elf_arm32_load_segments(binary)
        bias = min((start for start, _, _ in segments), default=0)
        return [(start - bias, end - bias, flags) for start, end, flags in segments]

    @staticmethod
    def _elf_arm32_address_bias(binary: Any) -> int | None:  # noqa: PLR0911
        """Return the bias from radare2 ARM32 addresses to ELF preferred VAs.

        radare2 builds may report either preferred VAs or addresses rebased by
        the lowest PT_LOAD address. Derive the domain from the executable
        ``.text`` section's file-to-memory mapping instead of assuming one.
        """
        try:
            sections = binary.get_sections()
            text = next((section for section in sections if section.get("name") == ".text"), None)
            if text is None:
                return None
            section_offset = int(text.get("paddr", -1))
            section_address = int(text.get("vaddr", -1))
            section_size = int(text.get("size", 0))
            if section_offset < 0 or section_address < 0 or section_size <= 0:
                return None
            with binary.path.open("rb") as stream:
                header = stream.read(_ELF32_HEADER_SIZE)
                if (
                    len(header) != _ELF32_HEADER_SIZE
                    or header[:6] != b"\x7fELF\x01\x01"
                    or int.from_bytes(header[18:20], "little") != _ELF_ARM_MACHINE
                ):
                    return None
                phoff = int.from_bytes(header[28:32], "little")
                phentsize = int.from_bytes(header[42:44], "little")
                phnum = int.from_bytes(header[44:46], "little")
                file_size = binary.path.stat().st_size
                if (
                    phentsize != _ELF32_PROGRAM_HEADER_SIZE
                    or phoff < _ELF32_HEADER_SIZE
                    or phnum == 0
                    or phoff + phentsize * phnum > file_size
                ):
                    return None
                stream.seek(phoff)
                table = stream.read(phentsize * phnum)
            if len(table) != phentsize * phnum:
                return None
            mappings: list[tuple[int, int]] = []
            load_bases: list[int] = []
            for index in range(phnum):
                p_type, p_offset, vaddr, _, filesz, memsz, flags, _ = struct.unpack_from(
                    "<IIIIIIII", table, index * phentsize
                )
                if p_type != 1:
                    continue
                if memsz == 0 or filesz > memsz or p_offset + filesz > file_size or vaddr + memsz >= 1 << 32:
                    return None
                load_bases.append(vaddr)
                if flags & 1 and p_offset <= section_offset and section_offset + section_size <= p_offset + filesz:
                    mappings.append((vaddr + section_offset - p_offset, vaddr))
            if len(mappings) != 1 or not load_bases:
                return None
            preferred_text, _load_base = mappings[0]
            bias = preferred_text - section_address
            image_base = min(load_bases)
            return bias if bias in {0, image_base} else None
        except (AttributeError, OSError, StopIteration, TypeError, ValueError, struct.error):
            return None

    @staticmethod
    def _elf_arm32_import_in_bounds(binary: Any, plt_address: Any, relocation: dict[str, Any]) -> bool:
        if not isinstance(plt_address, int) or plt_address <= 0 or plt_address % 4:
            return False
        slot = relocation.get("vaddr")
        if not isinstance(slot, int) or slot <= 0 or slot % 4 or relocation.get("ntype") != _ELF_ARM_JUMP_SLOT:
            return False
        try:
            sections = binary.get_sections()
            segments = APIHashingPass._elf_arm32_load_segments(binary)
            address_bias = APIHashingPass._elf_arm32_address_bias(binary)
        except (AttributeError, OSError, TypeError, ValueError, RuntimeError):
            return False
        if address_bias is None:
            return False
        plt_ok = any(
            section.get("name") == ".plt"
            and "x" in str(section.get("perm", "")).lower()
            and int(section.get("vaddr", 0)) <= plt_address < int(section.get("vaddr", 0)) + int(section.get("size", 0))
            for section in sections
        )
        got_ok = any(
            section.get("name") in {".got", ".got.plt"}
            and "w" in str(section.get("perm", "")).lower()
            and "x" not in str(section.get("perm", "")).lower()
            and int(section.get("vaddr", 0)) <= slot
            and slot + _ELF_ARM32_INSTRUCTION_SIZE <= int(section.get("vaddr", 0)) + int(section.get("size", 0))
            for section in sections
        )
        return (
            plt_ok
            and got_ok
            and APIHashingPass._elf_arm32_plt_targets_slot(binary, plt_address, slot)
            and APIHashingPass._elf_arm32_in_load_segment(segments, plt_address + address_bias, 4, executable=True)
            and APIHashingPass._elf_arm32_in_load_segment(
                segments, slot + address_bias, _ELF_ARM32_INSTRUCTION_SIZE, writable=True
            )
        )

    @staticmethod
    def _elf_arm32_plt_targets_slot(binary: Any, plt_address: int, slot: int) -> bool:
        """Prove the supported three-instruction A32 PLT entry computes its relocation's GOT slot."""
        try:
            raw = binary.read_bytes(plt_address, 3 * _ELF_ARM32_INSTRUCTION_SIZE)
        except (AttributeError, OSError, TypeError, ValueError, RuntimeError):
            return False
        if not isinstance(raw, bytes) or len(raw) != 3 * _ELF_ARM32_INSTRUCTION_SIZE:
            return False
        add_pc = int.from_bytes(raw[0:4], "little")
        add_ip = int.from_bytes(raw[4:8], "little")
        load_pc = int.from_bytes(raw[8:12], "little")

        def add_immediate(word: int, base_register: int) -> int | None:
            if (
                word & _ARM32_BRANCH_CONDITION_MASK != _ARM32_CONDITION_AL
                or (word >> 25) & 0x7 != 0b001
                or (word >> 21) & 0xF != _ARM32_ADD_OPCODE
                or (word >> 20) & 1
                or (word >> 16) & 0xF != base_register
                or (word >> 12) & 0xF != _ARM32_IP_REGISTER
            ):
                return None
            immediate = word & 0xFF
            rotate = ((word >> 8) & 0xF) * 2
            return ror32(immediate, rotate) if rotate else immediate

        first_add = add_immediate(add_pc, _ARM32_PC_REGISTER)
        second_add = add_immediate(add_ip, _ARM32_IP_REGISTER)
        if first_add is None or second_add is None:
            return False
        if (
            load_pc & _ARM32_BRANCH_CONDITION_MASK != _ARM32_CONDITION_AL
            or (load_pc >> 26) & 0x3 != 0b01
            or (load_pc >> 25) & 1
            or (load_pc >> 24) & 1 != 1
            or (load_pc >> 22) & 1
            or (load_pc >> 21) & 1 != 1
            or (load_pc >> 20) & 1 != 1
            or (load_pc >> 16) & 0xF != _ARM32_IP_REGISTER
            or (load_pc >> 12) & 0xF != _ARM32_PC_REGISTER
        ):
            return False
        ip = plt_address + 8 + first_add + second_add
        displacement = load_pc & 0xFFF
        target_slot = ip + displacement if (load_pc >> 23) & 1 else ip - displacement
        return 0 <= target_slot < 1 << 32 and target_slot == slot

    @staticmethod
    def _elf_arm32_image_base(binary: Any) -> int:
        """Return the lowest PT_LOAD address, the offset radare2 removes from ET_EXEC analysis VAs."""
        try:
            segments = APIHashingPass._elf_arm32_load_segments(binary)
            return min((start for start, _, _ in segments), default=0)
        except (AttributeError, TypeError, ValueError, OSError, RuntimeError):
            return 0

    @staticmethod
    def _elf_aarch64_import_in_bounds(binary: Any, plt_address: Any, relocation: dict[str, Any]) -> bool:
        if not isinstance(plt_address, int) or plt_address <= 0:
            return False
        slot = relocation.get("vaddr")
        if (
            not isinstance(slot, int)
            or slot <= 0
            or slot % 8
            or plt_address % _ARM64_INSTRUCTION_SIZE
            or relocation.get("ntype") != _ELF_AARCH64_JUMP_SLOT
        ):
            return False
        try:
            sections = binary.get_sections()
            segments = APIHashingPass._elf_aarch64_load_segments(binary)
        except (AttributeError, OSError, TypeError, ValueError, RuntimeError):
            return False
        plt_is_loaded_code = any(
            str(section.get("name", "")) == ".plt"
            and "x" in str(section.get("perm", "")).lower()
            and int(section.get("vaddr", 0)) <= plt_address < int(section.get("vaddr", 0)) + int(section.get("size", 0))
            for section in sections
        )
        slot_is_loaded_data = any(
            str(section.get("name", "")) in {".got", ".got.plt"}
            and "w" in str(section.get("perm", "")).lower()
            and "x" not in str(section.get("perm", "")).lower()
            and int(section.get("vaddr", 0)) <= slot < int(section.get("vaddr", 0)) + int(section.get("size", 0))
            for section in sections
        )
        return (
            plt_is_loaded_code
            and slot_is_loaded_data
            and APIHashingPass._elf_aarch64_in_load_segment(segments, plt_address, 4, executable=True)
            and APIHashingPass._elf_aarch64_in_load_segment(segments, slot, 8, writable=True)
        )

    @staticmethod
    def _elf_aarch64_load_segments(binary: Any) -> list[tuple[int, int, int]]:
        """Parse bounded PT_LOAD ranges for the ELF AArch64 mutation boundary."""
        try:
            path = binary.path
            file_size = path.stat().st_size
            with path.open("rb") as stream:
                header = stream.read(_ELF64_HEADER_SIZE)
                if (
                    len(header) != _ELF64_HEADER_SIZE
                    or header[:6] != b"\x7fELF\x02\x01"
                    or int.from_bytes(header[18:20], "little") != _ELF_AARCH64_MACHINE
                ):
                    return []
                phoff = int.from_bytes(header[32:40], "little")
                phentsize = int.from_bytes(header[54:56], "little")
                phnum = int.from_bytes(header[56:58], "little")
                if (
                    phentsize != _ELF64_PROGRAM_HEADER_SIZE
                    or phoff < _ELF64_HEADER_SIZE
                    or phnum == 0
                    or phoff + phentsize * phnum > file_size
                ):
                    return []
                stream.seek(phoff)
                table = stream.read(phentsize * phnum)
        except (AttributeError, OSError, TypeError, ValueError):
            return []
        if len(table) != phentsize * phnum:
            return []
        segments = []
        for index in range(phnum):
            offset = index * phentsize
            p_type = int.from_bytes(table[offset : offset + 4], "little")
            flags = int.from_bytes(table[offset + 4 : offset + 8], "little")
            vaddr = int.from_bytes(table[offset + 16 : offset + 24], "little")
            memsz = int.from_bytes(table[offset + 40 : offset + 48], "little")
            if p_type == 1 and memsz and vaddr + memsz < 1 << 64:
                segments.append((vaddr, vaddr + memsz, flags))
        return segments

    @staticmethod
    def _elf_aarch64_in_load_segment(
        segments: list[tuple[int, int, int]],
        address: int,
        size: int,
        *,
        executable: bool = False,
        writable: bool = False,
    ) -> bool:
        if address < 0 or size <= 0 or address + size >= 1 << 64:
            return False
        return any(
            start <= address and address + size <= end and bool(flags & 1) == executable and (not writable or flags & 2)
            for start, end, flags in segments
        )

    @staticmethod
    def _armnt_import_thunk(r2: Any, iat_addresses: set[int], image_base: int) -> int | None:
        """Find a Thumb import thunk that loads one known IAT slot then jumps through it."""
        for function in r2.cmdj("aflj") or []:
            address = function.get("addr", function.get("offset"))
            if not isinstance(address, int):
                continue
            instructions = r2.cmdj(f"pdj {_ARMNT_THUNK_INSTRUCTION_COUNT} @ 0x{address:x}") or []
            if len(instructions) != _ARMNT_THUNK_INSTRUCTION_COUNT or any(
                instruction.get("reloc") is not False for instruction in instructions
            ):
                continue
            first, second, third = (str(instruction.get("disasm", "")).lower() for instruction in instructions)
            if (
                not first.startswith("movw ip,")
                or not second.startswith("movt ip,")
                or third
                not in {
                    "ldr pc, [ip]",
                    "ldr.w pc, [ip]",
                }
            ):
                continue
            try:
                low = int(first.rsplit(",", 1)[1], 0)
                high = int(second.rsplit(",", 1)[1], 0)
            except (IndexError, ValueError):
                continue
            pointer = (high << 16) | low
            if pointer in iat_addresses or pointer + image_base in iat_addresses:
                return address
        return None

    @staticmethod
    def _is_pe_armnt(binary: Any) -> bool:
        try:
            return (read_pe_header(binary.path) or {}).get("machine") == _PE_ARMNT_MACHINE
        except (AttributeError, OSError, TypeError, ValueError):
            return False

    @staticmethod
    def _is_pe_arm64(binary: Any) -> bool:
        try:
            return (read_pe_header(binary.path) or {}).get("machine") == _PE_ARM64_MACHINE
        except (AttributeError, OSError, TypeError, ValueError):
            return False

    @staticmethod
    def _is_pe_x64(binary: Any) -> bool:
        try:
            return (read_pe_header(binary.path) or {}).get("machine") == _PE_AMD64_MACHINE
        except (AttributeError, OSError, TypeError, ValueError):
            return False

    @staticmethod
    def _resolve_pe_arm64_import_thunk(r2: Any, iat_address: int) -> int | None:
        """Find only a three-instruction ADRP/LDR/BR thunk for this IAT slot."""
        for xref in r2.cmdj(f"axtj @ {iat_address}") or []:
            load_address = xref.get("from")
            if not isinstance(load_address, int) or load_address < _ARM64_INSTRUCTION_SIZE:
                continue
            # PE import xrefs commonly identify the LDR instruction, while
            # radare2's fcn_addr can be skewed by nearby unreachable code.
            function_address = load_address - _ARM64_INSTRUCTION_SIZE
            instructions = r2.cmdj(f"pdj {_ARM64_THUNK_INSTRUCTION_COUNT} @ 0x{function_address:x}") or []
            if len(instructions) != _ARM64_THUNK_INSTRUCTION_COUNT or any(
                instruction.get("reloc") is not False for instruction in instructions
            ):
                continue
            first, second, third = instructions
            references = second.get("refs") or []
            if (
                first.get("addr") == function_address
                and second.get("addr") == function_address + _ARM64_INSTRUCTION_SIZE
                and third.get("addr") == function_address + 2 * _ARM64_INSTRUCTION_SIZE
                and first.get("disasm", "").lower().startswith("adrp x16,")
                and second.get("disasm", "").lower().startswith("ldr x16, [x16,")
                and any(reference.get("addr") == iat_address for reference in references)
                and third.get("disasm", "").lower() == "br x16"
            ):
                return function_address
        return None

    @staticmethod
    def _is_macho_arm64(binary: Any) -> bool:
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return False
        try:
            binary_info = (r2.cmdj("ij") or {}).get("bin") or {}
        except (ValueError, OSError, BrokenPipeError, RuntimeError):
            return False
        return (
            binary_info.get("bintype") == "mach0"
            and binary_info.get("bits") == _ARM64_BITS
            and binary_info.get("arch") in {"arm", "arm64", "aarch64"}
        )

    @staticmethod
    def _is_macho_i386(binary: Any) -> bool:
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return False
        try:
            binary_info = (r2.cmdj("ij") or {}).get("bin") or {}
        except (ValueError, OSError, BrokenPipeError, RuntimeError):
            return False
        return (
            binary_info.get("bintype") == "mach0"
            and binary_info.get("bits") == _I386_BITS
            and binary_info.get("arch") == "x86"
            and binary_info.get("machine") == "386"
        )

    @staticmethod
    def _macho_arm32_metadata(binary: Any) -> dict[str, Any] | None:  # noqa: PLR0911
        path = getattr(binary, "path", None)
        if path is None:
            return None
        try:
            raw = path.read_bytes()
        except (AttributeError, OSError, TypeError):
            return None
        if len(raw) < _MACHO32_HEADER_SIZE or raw[:4] != b"\xce\xfa\xed\xfe":
            return None
        filetype = int.from_bytes(raw[12:16], "little")
        command_count = int.from_bytes(raw[16:20], "little")
        command_offset = _MACHO32_HEADER_SIZE
        segments: list[dict[str, int]] = []
        sections: list[dict[str, Any]] = []
        for _ in range(command_count):
            if command_offset + _MACHO32_LOAD_COMMAND_SIZE > len(raw):
                return None
            command = int.from_bytes(raw[command_offset : command_offset + 4], "little")
            command_size = int.from_bytes(raw[command_offset + 4 : command_offset + 8], "little")
            if command_size < _MACHO32_LOAD_COMMAND_SIZE or command_offset + command_size > len(raw):
                return None
            if command == _MACHO32_SEGMENT_COMMAND:
                if command_size < _MACHO32_SEGMENT_HEADER_SIZE:
                    return None
                segment_name = (
                    raw[command_offset + 8 : command_offset + 24].split(b"\0", 1)[0].decode("ascii", errors="ignore")
                )
                segment = {
                    "name": segment_name,
                    "vmaddr": int.from_bytes(raw[command_offset + 24 : command_offset + 28], "little"),
                    "vmsize": int.from_bytes(raw[command_offset + 28 : command_offset + 32], "little"),
                    "fileoff": int.from_bytes(raw[command_offset + 32 : command_offset + 36], "little"),
                    "filesize": int.from_bytes(raw[command_offset + 36 : command_offset + 40], "little"),
                }
                section_count = int.from_bytes(raw[command_offset + 48 : command_offset + 52], "little")
                if _MACHO32_SEGMENT_HEADER_SIZE + section_count * _MACHO32_SECTION_SIZE > command_size:
                    return None
                segments.append(segment)
                for index in range(section_count):
                    section_offset = command_offset + _MACHO32_SEGMENT_HEADER_SIZE + index * _MACHO32_SECTION_SIZE
                    sections.append(
                        {
                            "name": raw[section_offset : section_offset + 16]
                            .split(b"\0", 1)[0]
                            .decode("ascii", errors="ignore"),
                            "segment": raw[section_offset + 16 : section_offset + 32]
                            .split(b"\0", 1)[0]
                            .decode("ascii", errors="ignore"),
                            "addr": int.from_bytes(raw[section_offset + 32 : section_offset + 36], "little"),
                            "size": int.from_bytes(raw[section_offset + 36 : section_offset + 40], "little"),
                            "offset": int.from_bytes(raw[section_offset + 40 : section_offset + 44], "little"),
                            "flags": int.from_bytes(raw[section_offset + 56 : section_offset + 60], "little"),
                            "reserved1": int.from_bytes(raw[section_offset + 60 : section_offset + 64], "little"),
                            "reserved2": int.from_bytes(raw[section_offset + 64 : section_offset + 68], "little"),
                        }
                    )
            command_offset += command_size
        if command_offset > len(raw) or filetype != _MACHO_ARM32_EXECUTE:
            return None
        return {"raw": raw, "segments": segments, "sections": sections}

    @staticmethod
    def _is_macho_arm32_slice(binary: Any) -> bool:
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return False
        try:
            info = (r2.cmdj("ij") or {}).get("bin") or {}
        except (ValueError, OSError, BrokenPipeError, RuntimeError):
            return False
        return (
            info.get("bintype") == "mach0"
            and info.get("bits") == _ARM32_BITS
            and info.get("arch") == "arm"
            and info.get("machine") == "v7"
        )

    @staticmethod
    def _is_macho_arm32(binary: Any) -> bool:
        return APIHashingPass._is_macho_arm32_slice(binary) and APIHashingPass._macho_arm32_metadata(binary) is not None

    @staticmethod
    def _macho_arm32_runtime_address(metadata: dict[str, Any], file_offset: int) -> int | None:
        for segment in metadata["segments"]:
            start = segment["fileoff"]
            end = start + segment["filesize"]
            if start <= file_offset < end:
                return int(segment["vmaddr"]) + file_offset - int(start)
        return None

    @staticmethod
    def _macho_arm32_import_stub(metadata: dict[str, Any], imported: dict[str, Any]) -> int | None:  # noqa: PLR0911
        sections = metadata["sections"]
        stubs = next(
            (section for section in sections if section["segment"] == "__TEXT" and section["name"] == "__stubs"),
            None,
        )
        lazy_pointers = next(
            (
                section
                for section in sections
                if section["segment"] == "__DATA" and section["name"] == "__la_symbol_ptr"
            ),
            None,
        )
        if (
            stubs is None
            or lazy_pointers is None
            or stubs["flags"] & 0xFF != _ARM32_STUB_SECTION_TYPE
            or lazy_pointers["flags"] & 0xFF != _ARM32_LAZY_POINTER_SECTION_TYPE
            or stubs["reserved2"] != _MACHO_ARM32_STUB_SIZE
        ):
            return None
        ordinal = imported.get("ordinal")
        stub_address = imported.get("address")
        if not isinstance(ordinal, int) or not isinstance(stub_address, int):
            return None
        index = ordinal - stubs["reserved1"]
        if index < 0 or index * _MACHO_ARM32_STUB_SIZE >= stubs["size"]:
            return None
        stub_offset = stubs["offset"] + index * _MACHO_ARM32_STUB_SIZE
        runtime_stub = APIHashingPass._macho_arm32_runtime_address(metadata, stub_offset)
        image_base = min((int(segment["vmaddr"]) for segment in metadata["segments"]), default=0)
        allowed_addresses = {stub_offset, runtime_stub, runtime_stub - image_base if runtime_stub is not None else None}
        if stub_address not in allowed_addresses or stub_offset + _MACHO_ARM32_STUB_SIZE > len(metadata["raw"]):
            return None
        stub = metadata["raw"][stub_offset : stub_offset + _MACHO_ARM32_STUB_SIZE]
        if (
            int.from_bytes(stub[:4], "little") != _ARM32_IMPORT_STUB_LOAD_IP
            or int.from_bytes(stub[4:8], "little") != _ARM32_IMPORT_STUB_LOAD_PC
        ):
            return None
        lazy_index = ordinal - lazy_pointers["reserved1"]
        if lazy_index < 0 or (lazy_index + 1) * 4 > lazy_pointers["size"]:
            return None
        pointer_address = lazy_pointers["addr"] + lazy_index * 4
        if int.from_bytes(stub[8:12], "little") != pointer_address:
            return None
        return runtime_stub

    @staticmethod
    def _macho_arm32_branch_targets_import(
        metadata: dict[str, Any], imported: dict[str, Any], branch_target: int | None
    ) -> bool:
        """Verify a direct A32 branch targets this import stub in a supported address domain."""
        runtime_stub = APIHashingPass._macho_arm32_import_stub(metadata, imported)
        if runtime_stub is None or branch_target is None:
            return False
        image_base = min((int(segment["vmaddr"]) for segment in metadata["segments"]), default=0)
        # radare2 releases can expose the same loaded stub as a file offset,
        # preferred VA, or image-relative address. _macho_arm32_import_stub
        # has already verified that imported["address"] is one of those domains.
        return branch_target in {int(imported["address"]), runtime_stub, runtime_stub - image_base}

    def _macho_arm32_result(self, imports_found: int, imports_hashed: int = 0) -> dict[str, Any]:
        """Return a stable result shape for both successful and rejected ARM32 runs."""
        return {
            "imports_found": imports_found,
            "imports_hashed": imports_hashed,
            "imports_skipped": max(0, imports_found - imports_hashed),
            "hash_algorithm": self.hash_algorithm,
            "architecture": "arm32-a32-dispatch",
        }

    @staticmethod
    def _arm32_branch_target(address: int, instruction: int) -> int | None:
        if (
            instruction & _ARM32_BRANCH_CONDITION_MASK != _ARM32_CONDITION_AL
            or instruction & _MACHO_ARM32_BRANCH_MASK != _MACHO_ARM32_BRANCH_OPCODE
        ):
            return None
        displacement = instruction & 0x00FFFFFF
        if displacement & 0x00800000:
            displacement -= 1 << 24
        return address + 8 + (displacement << 2)

    @staticmethod
    def _encode_arm32_branch(source: int, target: int, *, link: bool, condition: int = 0xE) -> bytes | None:
        displacement = target - (source + 8)
        if displacement % _ARM32_WORD_SIZE or not -(1 << 25) <= displacement < (1 << 25):
            return None
        opcode = (condition << 28) | _MACHO_ARM32_BRANCH_OPCODE | (_ARM32_BRANCH_LINK_BIT if link else 0)
        return (opcode | ((displacement >> 2) & 0x00FFFFFF)).to_bytes(4, "little")

    @staticmethod
    def _encode_arm32_mov16(register: int, immediate: int, *, top: bool) -> bytes:
        opcode = 0xE3400000 if top else 0xE3000000
        word = opcode | (register << 12) | ((immediate & 0xF000) << 4) | (immediate & 0x0FFF)
        return word.to_bytes(4, "little")

    @staticmethod
    def _build_arm32_dispatch_blob(  # noqa: PLR0911
        imports: list[dict[str, Any]], cave_address: int, runtime_stubs: list[int]
    ) -> tuple[bytes, list[int]] | None:
        count = len(imports)
        if count < _ARM32_STUB_IMPORT_COUNT or len(runtime_stubs) != count:
            return None
        hashes = [int(imported["hash"]) for imported in imports]
        if len(set(hashes)) != count:
            return None
        dispatcher = cave_address + count * 12
        code = bytearray()
        trampoline_offsets: list[int] = []
        for imported in imports:
            trampoline_offsets.append(len(code))
            hash_value = int(imported["hash"])
            code.extend(APIHashingPass._encode_arm32_mov16(12, hash_value & 0xFFFF, top=False))
            code.extend(APIHashingPass._encode_arm32_mov16(12, hash_value >> 16, top=True))
            branch_address = cave_address + len(code)
            branch = APIHashingPass._encode_arm32_branch(branch_address, dispatcher, link=False)
            if branch is None:
                return None
            code.extend(branch)

        code.extend(_ARM32_PUSH_R4.to_bytes(_ARM32_WORD_SIZE, "little"))
        group_addresses: list[int] = []
        for imported in imports:
            group_addresses.append(cave_address + len(code))
            hash_value = int(imported["hash"])
            code.extend(APIHashingPass._encode_arm32_mov16(4, hash_value & 0xFFFF, top=False))
            code.extend(APIHashingPass._encode_arm32_mov16(4, hash_value >> 16, top=True))
            code.extend(_ARM32_CMP_R12_R4.to_bytes(_ARM32_WORD_SIZE, "little"))
            branch_address = cave_address + len(code)
            next_group = branch_address + _ARM32_CONDITIONAL_BRANCH_SKIP_BYTES
            branch = APIHashingPass._encode_arm32_branch(
                branch_address, next_group, link=False, condition=_ARM32_BNE_CONDITION
            )
            if branch is None:
                return None
            code.extend(branch)
            code.extend(_ARM32_POP_R4.to_bytes(_ARM32_WORD_SIZE, "little"))
            ldr_address = cave_address + len(code)
            literal_address = dispatcher + 8 + count * 24 + (len(group_addresses) - 1) * 4
            displacement = literal_address - (ldr_address + 8)
            if not 0 <= displacement <= _ARM32_LITERAL_MAX_DISPLACEMENT:
                return None
            code.extend((0xE59FF000 | displacement).to_bytes(4, "little"))  # ldr pc, [pc, #literal]
        code.extend(_ARM32_UDF.to_bytes(_ARM32_WORD_SIZE, "little"))
        code.extend(b"".join(address.to_bytes(4, "little") for address in runtime_stubs))
        expected_size = count * 40 + 8
        if len(code) != expected_size:
            return None
        return bytes(code), trampoline_offsets

    @staticmethod
    def _find_arm32_caves(binary: Any, min_size: int) -> list[CodeCave]:  # noqa: PLR0912
        caves: list[CodeCave] = []
        if binary.r2 is None:
            return caves
        for section in binary.get_sections():
            if not section.get("name", "").endswith("__text") or "x" not in str(section.get("perm", "")):
                continue
            start, size = int(section.get("vaddr", 0)), int(section.get("size", 0))
            data = binary.read_bytes(start, size)
            if len(data) != size:
                continue
            offset = 0
            while offset + min_size <= size:
                run_start = offset
                while (
                    offset + _ARM32_WORD_SIZE <= size
                    and int.from_bytes(data[offset : offset + _ARM32_WORD_SIZE], "little") == _MACHO_ARM32_NOP
                ):
                    offset += _ARM32_WORD_SIZE
                run_size = offset - run_start
                if min_size <= run_size <= _MACHO_ARM32_MAX_CAVE_SIZE and run_start >= _ARM32_WORD_SIZE:
                    guard_address = start + run_start - _ARM32_WORD_SIZE
                    guard = int.from_bytes(data[run_start - _ARM32_WORD_SIZE : run_start], "little")
                    cave_start, cave_end = start + run_start, start + offset
                    safe = (
                        guard & _ARM32_UNCONDITIONAL_BRANCH_MASK == _ARM32_UNCONDITIONAL_BRANCH
                        and APIHashingPass._arm32_branch_target(guard_address, guard) == cave_end
                    )
                    if safe:
                        for address in range(cave_start, cave_end, _ARM32_WORD_SIZE):
                            try:
                                if binary.r2.cmdj(f"axtj @ 0x{address:x}"):
                                    safe = False
                                    break
                            except (ValueError, OSError, BrokenPipeError, RuntimeError):
                                safe = False
                                break
                    if safe:
                        caves.append(CodeCave(cave_start, run_size, section["name"], True))
                if offset == run_start:
                    offset += _ARM32_WORD_SIZE
        return caves

    def _apply_macho_arm32_hashed_imports(  # noqa: PLR0911, PLR0912, PLR0915
        self, binary: Any, imports: list[dict[str, Any]]
    ) -> dict[str, Any]:
        metadata = self._macho_arm32_metadata(binary)
        if metadata is None or binary.r2 is None:
            return self._macho_arm32_result(len(imports))

        selected: list[dict[str, Any]] = []
        call_sites: dict[int, tuple[int, bytes]] = {}
        for ordinal, source_import in enumerate(imports):
            name = source_import.get("name", "")
            hash_value = self._hash_known_api(name)
            if hash_value is None:
                continue
            imported = {**source_import, "ordinal": source_import.get("ordinal", ordinal), "hash": hash_value}
            runtime_stub = self._macho_arm32_import_stub(metadata, imported)
            if runtime_stub is None:
                logger.warning("Skipping Mach-O ARM32 API hashing: import stub is not verified for %s", name)
                return self._macho_arm32_result(len(imports))
            xrefs, _diagnostics = self._find_import_xrefs(binary, imported)
            if not xrefs:
                continue
            for xref in xrefs:
                if xref.get("perm") and "x" not in xref["perm"]:
                    continue
                call_site = xref.get("from", 0)
                original = binary.read_bytes(call_site, 4) if call_site else b""
                if len(original) != _ARM32_WORD_SIZE:
                    logger.warning("Skipping Mach-O ARM32 API hashing: unreadable call site for %s", name)
                    return self._macho_arm32_result(len(imports))
                instruction = int.from_bytes(original, "little")
                decoded = binary.r2.cmdj(f"pdj 1 @ 0x{call_site:x}") or []
                if (
                    instruction & _ARM32_BRANCH_CONDITION_MASK != _ARM32_CONDITION_AL
                    or instruction & _MACHO_ARM32_BRANCH_MASK != _MACHO_ARM32_BRANCH_OPCODE
                    or instruction & _ARM32_BRANCH_LINK_BIT == 0
                    or not self._macho_arm32_branch_targets_import(
                        metadata, imported, self._arm32_branch_target(call_site, instruction)
                    )
                    or len(decoded) != 1
                    or decoded[0].get("reloc") is not False
                ):
                    logger.warning("Skipping Mach-O ARM32 API hashing: unverified A32 BL for %s", name)
                    return self._macho_arm32_result(len(imports))
                if call_site in call_sites:
                    logger.warning("Skipping Mach-O ARM32 API hashing: call site maps to multiple imports")
                    return self._macho_arm32_result(len(imports))
                call_sites[call_site] = (len(selected), original)
            imported["runtime_stub"] = runtime_stub
            selected.append(imported)

        if len(selected) < _ARM32_STUB_IMPORT_COUNT or len({item["hash"] for item in selected}) != len(selected):
            logger.warning("Skipping Mach-O ARM32 API hashing: dispatch requires two distinct verified imports")
            return self._macho_arm32_result(len(imports))

        blob_size = len(selected) * 40 + 8
        caves = self._find_arm32_caves(binary, blob_size)
        if not caves:
            logger.warning("Skipping Mach-O ARM32 API hashing: no guarded __text cave fits the dispatcher")
            return self._macho_arm32_result(len(imports))
        cave = caves[0]
        cave_address = cave.address
        built = self._build_arm32_dispatch_blob(
            selected, cave_address, [int(item["runtime_stub"]) for item in selected]
        )
        if built is None:
            return self._macho_arm32_result(len(imports))
        blob, trampoline_offsets = built

        patched: list[tuple[int, bytes, bytes]] = []
        for call_site, (import_index, original) in call_sites.items():
            target = cave_address + trampoline_offsets[import_index]
            replacement = self._encode_arm32_branch(call_site, target, link=True)
            if replacement is None:
                logger.warning("Skipping Mach-O ARM32 API hashing: A32 call is out of branch range")
                return self._macho_arm32_result(len(imports))
            patched.append((call_site, original, replacement))

        original_cave = binary.read_bytes(cave_address, len(blob))
        if len(original_cave) != len(blob):
            return self._macho_arm32_result(len(imports))
        selected_names = [str(item["name"]) for item in selected]
        if not self._commit_arm32_hash_dispatch(
            binary,
            [(cave_address, original_cave, blob), *patched],
            record_fields={
                "start_address": cave_address,
                "original_disasm": f"verified Mach-O ARM32 imports: {', '.join(selected_names)}",
                "mutated_disasm": "A32 r12 hash dispatcher selects verified import stubs",
                "metadata": {
                    "dispatch": "known-import-hash-table",
                    "imports": selected_names,
                    "hashes": {str(item["name"]): f"0x{item['hash']:08x}" for item in selected},
                    "patched_call_sites": [
                        {
                            "address": hex(address),
                            "original_bytes": original.hex(),
                            "patched_bytes": replacement.hex(),
                            "import": selected[call_sites[address][0]]["name"],
                        }
                        for address, original, replacement in patched
                    ],
                },
            },
        ):
            return self._macho_arm32_result(len(imports))
        return self._macho_arm32_result(len(imports), len(selected))

    @staticmethod
    def _find_elf_arm32_caves(binary: Any, min_size: int) -> list[CodeCave]:
        caves: list[CodeCave] = []
        if binary.r2 is None:
            return caves
        segments = APIHashingPass._elf_arm32_load_segments(binary)
        address_bias = APIHashingPass._elf_arm32_address_bias(binary)
        if not segments or address_bias is None:
            return caves
        for section in binary.get_sections():
            if section.get("name") != ".text" or "x" not in str(section.get("perm", "")).lower():
                continue
            start, size = int(section.get("vaddr", 0)), int(section.get("size", 0))
            data = binary.read_bytes(start, size)
            if len(data) != size:
                continue
            offset = 0
            while offset + min_size <= size:
                run_start = offset
                while (
                    offset + _ELF_ARM32_INSTRUCTION_SIZE <= size
                    and int.from_bytes(data[offset : offset + _ELF_ARM32_INSTRUCTION_SIZE], "little")
                    == _MACHO_ARM32_NOP
                ):
                    offset += _ELF_ARM32_INSTRUCTION_SIZE
                run_size = offset - run_start
                cave_start, cave_end = start + run_start, start + offset
                if (
                    min_size <= run_size <= _MACHO_ARM32_MAX_CAVE_SIZE
                    and run_start >= _ELF_ARM32_INSTRUCTION_SIZE
                    and APIHashingPass._elf_arm32_in_load_segment(
                        segments, cave_start + address_bias, run_size, executable=True
                    )
                ):
                    guard = int.from_bytes(data[run_start - _ELF_ARM32_INSTRUCTION_SIZE : run_start], "little")
                    safe = (
                        guard & _ARM32_UNCONDITIONAL_BRANCH_MASK == _ARM32_UNCONDITIONAL_BRANCH
                        and APIHashingPass._arm32_branch_target(cave_start - _ELF_ARM32_INSTRUCTION_SIZE, guard)
                        == cave_end
                    )
                    if safe:
                        try:
                            safe = not any(
                                binary.r2.cmdj(f"axtj @ 0x{address:x}")
                                for address in range(cave_start, cave_end, _ELF_ARM32_INSTRUCTION_SIZE)
                            )
                        except (ValueError, OSError, BrokenPipeError, RuntimeError):
                            safe = False
                    if safe:
                        caves.append(CodeCave(cave_start, run_size, ".text", True))
                if offset == run_start:
                    offset += 4
        return caves

    def _apply_elf_arm32_hashed_imports(  # noqa: PLR0911, PLR0912
        self, binary: Any, imports: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Hash-dispatch only verified ELF32 ARM A32 JUMP_SLOT imports as one transaction."""
        if binary.r2 is None:
            return {"imports_found": len(imports), "imports_hashed": 0, "imports_skipped": len(imports)}
        selected: list[dict[str, Any]] = []
        call_sites: dict[int, tuple[int, bytes]] = {}
        for imported in imports:
            hash_value = self._hash_known_api(str(imported.get("name", "")))
            if hash_value is None:
                continue
            item = {**imported, "hash": hash_value}
            xrefs, _ = self._find_import_xrefs(binary, item)
            if not xrefs:
                continue
            index = len(selected)
            for xref in xrefs:
                site = xref.get("from", 0)
                original = binary.read_bytes(site, _ELF_ARM32_INSTRUCTION_SIZE) if site else b""
                word = int.from_bytes(original, "little") if len(original) == _ELF_ARM32_INSTRUCTION_SIZE else 0
                decoded = binary.r2.cmdj(f"pdj 1 @ 0x{site:x}") or [] if site else []
                if (
                    len(original) != _ELF_ARM32_INSTRUCTION_SIZE
                    or word & _ARM32_BRANCH_CONDITION_MASK != _ARM32_CONDITION_AL
                    or word & _MACHO_ARM32_BRANCH_MASK != _MACHO_ARM32_BRANCH_OPCODE
                    or word & _ARM32_BRANCH_LINK_BIT == 0
                    or self._arm32_branch_target(site, word) != item["address"]
                    or len(decoded) != 1
                    or decoded[0].get("reloc") is not False
                    or site in call_sites
                ):
                    logger.warning("Skipping ELF ARM32 API hashing: unsupported or ambiguous A32 call site")
                    return {"imports_found": len(imports), "imports_hashed": 0, "imports_skipped": len(imports)}
                call_sites[site] = (index, original)
            selected.append(item)
        if len(selected) < _ELF_ARM32_MIN_IMPORTS or len({item["hash"] for item in selected}) != len(selected):
            return {"imports_found": len(imports), "imports_hashed": 0, "imports_skipped": len(imports)}

        blob_size = len(selected) * 40 + 8
        caves = self._find_elf_arm32_caves(binary, blob_size)
        if not caves:
            return {"imports_found": len(imports), "imports_hashed": 0, "imports_skipped": len(imports)}
        cave = caves[0]
        address_bias = self._elf_arm32_address_bias(binary)
        if address_bias is None:
            return {"imports_found": len(imports), "imports_hashed": 0, "imports_skipped": len(imports)}
        runtime_stubs = [int(item["address"]) + address_bias for item in selected]
        built = self._build_arm32_dispatch_blob(selected, cave.address, runtime_stubs)
        if built is None:
            return {"imports_found": len(imports), "imports_hashed": 0, "imports_skipped": len(imports)}
        blob, offsets = built
        patches: list[tuple[int, bytes, bytes]] = []
        for site, (index, original) in call_sites.items():
            replacement = self._encode_arm32_branch(site, cave.address + offsets[index], link=True)
            if replacement is None:
                return {"imports_found": len(imports), "imports_hashed": 0, "imports_skipped": len(imports)}
            patches.append((site, original, replacement))
        original_cave = binary.read_bytes(cave.address, len(blob))
        if len(original_cave) != len(blob):
            return {"imports_found": len(imports), "imports_hashed": 0, "imports_skipped": len(imports)}
        if not self._commit_arm32_hash_dispatch(
            binary,
            [(cave.address, original_cave, blob), *patches],
            record_fields={
                "start_address": cave.address,
                "original_disasm": "verified ELF ARM32 JUMP_SLOT imports",
                "mutated_disasm": "A32 hash dispatcher selects verified PLT entries",
                "metadata": {
                    "dispatch": "known-import-hash-table",
                    "imports": [item["name"] for item in selected],
                    "patched_call_sites": [
                        {
                            "address": hex(site),
                            "original_bytes": original.hex(),
                            "patched_bytes": replacement.hex(),
                            "import": selected[call_sites[site][0]]["name"],
                        }
                        for site, original, replacement in patches
                    ],
                },
            },
        ):
            return {"imports_found": len(imports), "imports_hashed": 0, "imports_skipped": len(imports)}
        return {
            "imports_found": len(imports),
            "imports_hashed": len(selected),
            "imports_skipped": len(imports) - len(selected),
            "hash_algorithm": self.hash_algorithm,
            "architecture": "elf-arm32-a32-dispatch",
            "resolution": "verified-plt-entry; dynamic linker behavior not emulated",
        }

    @staticmethod
    def _restore_elf_arm32_writes(binary: Any, originals: list[tuple[int, bytes]]) -> bool:
        """Restore writes in reverse order and verify every byte, regardless of writer return values."""
        restored = True
        for address, original in reversed(originals):
            try:
                binary.write_bytes(address, original)
                restored = binary.read_bytes(address, len(original)) == original and restored
            except Exception:
                restored = False
        return restored

    def _commit_arm32_hash_dispatch(
        self,
        binary: Any,
        writes: list[tuple[int, bytes, bytes]],
        *,
        record_fields: dict[str, Any],
    ) -> bool:
        """Install an ARM32 hash dispatcher and its call sites as one verified transaction."""
        if not writes or any(not original or len(original) != len(replacement) for _, original, replacement in writes):
            return False
        spans = sorted((address, address + len(original)) for address, original, replacement in writes)
        if any(start < previous_end for (_, previous_end), (start, _) in pairwise(spans)):
            logger.warning("Skipping ARM32 API hash dispatch with overlapping cave or call-site writes")
            return False

        attempted: list[tuple[int, bytes]] = []
        record_count = len(self._records)

        def rollback(cause: Exception | None = None) -> None:
            if self._restore_elf_arm32_writes(binary, attempted):
                return
            error = MutationRollbackError(
                "ARM32 API hash dispatch rollback failed: could not verify every cave and call-site byte; "
                "binary must not be saved"
            )
            if cause is not None:
                raise error from cause
            raise error

        for address, original, replacement in writes:
            try:
                current = binary.read_bytes(address, len(original))
            except Exception as read_error:
                rollback(read_error)
                raise
            if current != original:
                rollback()
                return False
            attempted.append((address, original))
            try:
                written = binary.write_bytes(address, replacement)
                actual = binary.read_bytes(address, len(replacement))
            except Exception as write_error:
                rollback(write_error)
                raise
            if not written or actual != replacement:
                rollback()
                return False

        original_cave, mutated_cave = writes[0][1], writes[0][2]
        record_count = len(self._records)
        validation_passed = True
        try:
            mutation_record = self._record_mutation(
                function_address=None,
                start_address=record_fields["start_address"],
                end_address=record_fields["start_address"] + len(mutated_cave),
                original_bytes=original_cave,
                mutated_bytes=mutated_cave,
                original_disasm=record_fields["original_disasm"],
                mutated_disasm=record_fields["mutated_disasm"],
                mutation_kind="api_hashing",
                metadata=record_fields["metadata"],
            )
            if self._validation_manager is not None:
                outcome = self._validation_manager.validate_mutation(binary, mutation_record.to_dict())
                validation_passed = outcome.passed
        except Exception as error:
            try:
                rollback(error)
            finally:
                del self._records[record_count:]
            raise
        if not validation_passed:
            try:
                rollback()
            finally:
                del self._records[record_count:]
            return False
        return True

    def _hash_known_api(self, api_name: str) -> int | None:
        """Check if API is in our list and return its hash."""
        api_lower = api_name.lower()
        for known in self.api_list:
            if known.lower() == api_lower:
                return self._hash_api(known)
        return None

    @staticmethod
    def _indirect_jump_target(instructions: list[dict[str, Any]]) -> int | None:
        if not instructions or instructions[0].get("type") not in {"mjmp", "irjmp"}:
            return None
        pointer = instructions[0].get("ptr")
        if pointer is None:
            return None
        try:
            return int(pointer, 0) if isinstance(pointer, str) else int(pointer)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _resolve_pe_import_thunk(binary: Any, name: str, iat_address: int, pe_header: dict[str, Any] | None) -> int:
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return iat_address
        image_base = (pe_header or {}).get("image_base")
        iat_addresses = {iat_address}
        if image_base:
            iat_addresses.add(image_base + iat_address)
        if pe_header is not None and not pe_header.get("is_pe32_plus") and image_base:
            try:
                functions = {
                    function.get("name"): function
                    for function in r2.cmdj("aflj") or []
                    if isinstance(function, dict) and function.get("name") and function.get("addr")
                }
                thunk = functions.get(f"sym._{name}")
                if thunk is not None:
                    thunk_address = _parse_xref_target(thunk.get("addr"))
                    instructions = r2.cmdj(f"pdj 1 @ 0x{thunk_address:x}") or [] if thunk_address else []
                    if (
                        thunk_address is not None
                        and isinstance(instructions, list)
                        and APIHashingPass._indirect_jump_target(instructions) in iat_addresses
                    ):
                        return thunk_address
            except (AttributeError, OSError, TypeError, ValueError, BrokenPipeError, RuntimeError):
                pass
            return iat_address

        for xref in r2.cmdj(f"axtj @ {iat_address}") or []:
            thunk_address = xref.get("from")
            if not thunk_address:
                continue
            try:
                thunk_address = int(thunk_address, 0) if isinstance(thunk_address, str) else int(thunk_address)
            except (TypeError, ValueError):
                continue
            instructions = r2.cmdj(f"pdj 1 @ 0x{thunk_address:x}") or []
            if APIHashingPass._indirect_jump_target(instructions) in iat_addresses:
                return thunk_address
        return iat_address

    @staticmethod
    def _find_pe_x86_iat_jump_thunk(
        binary: Any, iat_addresses: set[int], *, image_base: int
    ) -> tuple[int | None, list[int]] | None:
        """Find a bounded x86 ``call -> jmp dword [IAT]`` chain without thunk symbols."""
        r2 = getattr(binary, "r2", None)
        if r2 is None or not iat_addresses:
            return None
        scan_inputs = APIHashingPass._pe_x86_scan_inputs(r2, image_base)
        if scan_inputs is None:
            return None
        executable_ranges, functions = scan_inputs
        scanned_bytes = 0
        scanned_instructions = 0
        direct_iat_call_sites: list[int] = []
        for function in functions[:_PE_IAT_SCAN_MAX_FUNCTIONS]:
            bounds = APIHashingPass._pe_scannable_function(function, executable_ranges, scanned_bytes)
            if bounds is None:
                continue
            function_address, function_size = bounds
            remaining_instructions = _PE_IAT_SCAN_MAX_INSTRUCTIONS - scanned_instructions
            if remaining_instructions <= 0:
                break
            instruction_limit = min(function_size, remaining_instructions)
            try:
                instructions = r2.cmdj(f"pdj {instruction_limit} @ 0x{function_address:x}") or []
            except (AttributeError, OSError, TypeError, ValueError, BrokenPipeError, RuntimeError):
                continue
            if not isinstance(instructions, list):
                continue
            scanned_bytes += function_size
            scanned_instructions += len(instructions)
            for instruction in instructions:
                target = APIHashingPass._pe_x86_call_target(instruction, iat_addresses)
                if target is None:
                    continue
                call_site, target_kind, target_address = target
                if target_kind == "iat":
                    direct_iat_call_sites.append(call_site)
                elif (
                    target_address is not None
                    and APIHashingPass._pe_address_in_ranges(target_address, _INDIRECT_IAT_CALL_SIZE, executable_ranges)
                    and APIHashingPass._pe_x86_verified_iat_jump(
                        binary, r2, target_address, iat_addresses, executable_ranges
                    )
                ):
                    return target_address, [call_site]
        return (None, direct_iat_call_sites) if direct_iat_call_sites else None

    @staticmethod
    def _pe_x86_scan_inputs(r2: Any, image_base: int) -> tuple[list[tuple[int, int]], list[Any]] | None:
        try:
            sections = r2.cmdj("iSj") or []
            functions = r2.cmdj("aflj") or []
        except (AttributeError, OSError, TypeError, ValueError, BrokenPipeError, RuntimeError):
            return None
        if not isinstance(sections, list) or not isinstance(functions, list):
            return None
        ranges = APIHashingPass._pe_executable_ranges(sections, image_base)
        return (ranges, functions) if ranges else None

    @staticmethod
    def _pe_executable_ranges(sections: list[Any], image_base: int) -> list[tuple[int, int]]:
        ranges = []
        for section in sections:
            if not isinstance(section, dict) or "x" not in str(section.get("perm", "")).lower():
                continue
            address = _parse_xref_target(section.get("vaddr"))
            size = _parse_xref_target(section.get("size"))
            if address is None or size is None or address < 0 or size <= 0:
                continue
            ranges.append((address, address + size))
            if image_base:
                ranges.append((image_base + address, image_base + address + size))
        return ranges

    @staticmethod
    def _pe_scannable_function(
        function: Any, executable_ranges: list[tuple[int, int]], scanned_bytes: int
    ) -> tuple[int, int] | None:
        if not isinstance(function, dict):
            return None
        address = _parse_xref_target(function.get("addr"))
        size = _parse_xref_target(function.get("size"))
        if (
            address is None
            or size is None
            or size <= 0
            or size > _PE_IAT_SCAN_MAX_FUNCTION_BYTES
            or not APIHashingPass._pe_address_in_ranges(address, size, executable_ranges)
            or scanned_bytes + size > _PE_IAT_SCAN_MAX_TOTAL_BYTES
        ):
            return None
        return address, size

    @staticmethod
    def _pe_address_in_ranges(address: int, size: int, ranges: list[tuple[int, int]]) -> bool:
        return any(start <= address and address + size <= end for start, end in ranges)

    @staticmethod
    def _pe_x86_call_target(instruction: Any, iat_addresses: set[int]) -> tuple[int, str, int | None] | None:
        if not isinstance(instruction, dict) or not str(instruction.get("opcode", "")).lower().startswith("call"):
            return None
        call_site = _parse_xref_target(instruction.get("addr"))
        if call_site is None:
            return None
        try:
            encoded = bytes.fromhex(str(instruction.get("bytes", "")))
        except ValueError:
            return None
        if (
            len(encoded) == _INDIRECT_IAT_CALL_SIZE
            and encoded[:2] == b"\xff\x15"
            and int.from_bytes(encoded[2:], "little") in iat_addresses
            and instruction.get("size") == _INDIRECT_IAT_CALL_SIZE
        ):
            return call_site, "iat", None
        if (
            len(encoded) != _RELATIVE_CALL_SIZE
            or encoded[0] != _X86_RELATIVE_CALL_OPCODE
            or instruction.get("size") != _RELATIVE_CALL_SIZE
        ):
            return None
        target = call_site + _RELATIVE_CALL_SIZE + int.from_bytes(encoded[1:], "little", signed=True)
        return call_site, "relative", target

    @staticmethod
    def _pe_x86_verified_iat_jump(
        binary: Any,
        r2: Any,
        address: int,
        iat_addresses: set[int],
        executable_ranges: list[tuple[int, int]],
    ) -> bool:
        try:
            encoded = binary.read_bytes(address, _INDIRECT_IAT_CALL_SIZE)
            instructions = r2.cmdj(f"pdj 1 @ 0x{address:x}") or []
        except (AttributeError, OSError, TypeError, ValueError, BrokenPipeError, RuntimeError):
            return False
        if (
            len(encoded) == _INDIRECT_IAT_CALL_SIZE
            and encoded[:2] == b"\xff\x25"
            and int.from_bytes(encoded[2:], "little") in iat_addresses
            and isinstance(instructions, list)
            and all(isinstance(item, dict) for item in instructions)
            and APIHashingPass._indirect_jump_target(instructions) in iat_addresses
        ):
            return True
        if (
            len(encoded) < _RELATIVE_CALL_SIZE
            or encoded[0] != _X86_RELATIVE_JUMP_OPCODE
            or not isinstance(instructions, list)
            or len(instructions) != 1
            or not isinstance(instructions[0], dict)
            or str(instructions[0].get("opcode", "")).lower().split(" ", 1)[0] != "jmp"
            or instructions[0].get("size") != _RELATIVE_CALL_SIZE
            or not APIHashingPass._pe_address_in_ranges(address, _RELATIVE_CALL_SIZE, executable_ranges)
        ):
            return False
        target = address + _RELATIVE_CALL_SIZE + int.from_bytes(encoded[1:5], "little", signed=True)
        if not APIHashingPass._pe_address_in_ranges(target, _INDIRECT_IAT_CALL_SIZE, executable_ranges):
            return False
        try:
            leaf_bytes = binary.read_bytes(target, _INDIRECT_IAT_CALL_SIZE)
            leaf_instructions = r2.cmdj(f"pdj 1 @ 0x{target:x}") or []
        except (AttributeError, OSError, TypeError, ValueError, BrokenPipeError, RuntimeError):
            return False
        return (
            len(leaf_bytes) == _INDIRECT_IAT_CALL_SIZE
            and leaf_bytes[:2] == b"\xff\x25"
            and int.from_bytes(leaf_bytes[2:], "little") in iat_addresses
            and isinstance(leaf_instructions, list)
            and all(isinstance(item, dict) for item in leaf_instructions)
            and APIHashingPass._indirect_jump_target(leaf_instructions) in iat_addresses
        )

    @staticmethod
    def _has_verified_pe_iat_callsite(binary: Any, iat_addresses: set[int], *, is_x64: bool) -> bool:
        """Verify a direct x86/x64 indirect call operand before using its IAT as fallback."""
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return False
        for iat_address in iat_addresses:
            try:
                xrefs = r2.cmdj(f"axtj @ {iat_address}") or []
            except (ValueError, OSError, BrokenPipeError, RuntimeError):
                continue
            for xref in xrefs:
                call_site = xref.get("from")
                try:
                    call_site = int(call_site, 0) if isinstance(call_site, str) else int(call_site)
                    call_bytes = binary.read_bytes(call_site, _INDIRECT_IAT_CALL_SIZE)
                except (TypeError, ValueError, OSError, RuntimeError):
                    continue
                if len(call_bytes) < _INDIRECT_IAT_CALL_SIZE or not call_bytes.startswith(b"\xff\x15"):
                    continue
                operand = int.from_bytes(call_bytes[2:6], "little", signed=is_x64)
                target = call_site + _INDIRECT_IAT_CALL_SIZE + operand if is_x64 else operand
                if target in iat_addresses:
                    return True
        return APIHashingPass._scan_decoded_pe_iat_calls(binary, iat_addresses, is_x64=is_x64)

    @staticmethod
    def _scan_decoded_pe_iat_calls(binary: Any, iat_addresses: set[int], *, is_x64: bool) -> bool:  # noqa: PLR0912
        """Find a direct IAT call only in bounded, decoded executable functions."""
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return False

        def as_int(value: Any) -> int | None:
            try:
                return int(value, 0) if isinstance(value, str) else int(value)
            except (TypeError, ValueError):
                return None

        try:
            executable_ranges = []
            for section in r2.cmdj("iSj") or []:
                permissions = str(section.get("perm", ""))
                address = as_int(section.get("vaddr"))
                size = as_int(section.get("size"))
                if "x" in permissions and address is not None and size is not None and size > 0:
                    executable_ranges.append((address, address + size))
            functions = r2.cmdj("aflj") or []
        except (AttributeError, OSError, TypeError, ValueError, BrokenPipeError, RuntimeError):
            return False
        if not executable_ranges or not functions:
            return False

        candidates: list[tuple[int, int]] = []
        for function in functions:
            address = as_int(function.get("addr"))
            size = as_int(function.get("size"))
            if address is None or size is None or size <= 0 or size > _PE_IAT_SCAN_MAX_FUNCTION_BYTES:
                continue
            if any(start <= address and address + size <= end for start, end in executable_ranges):
                candidates.append((address, size))

        scanned_bytes = 0
        scanned_instructions = 0
        for address, size in sorted(set(candidates))[:_PE_IAT_SCAN_MAX_FUNCTIONS]:
            if scanned_bytes + size > _PE_IAT_SCAN_MAX_TOTAL_BYTES:
                break
            remaining_instructions = _PE_IAT_SCAN_MAX_INSTRUCTIONS - scanned_instructions
            if remaining_instructions <= 0:
                break
            instruction_limit = min(size, remaining_instructions)
            try:
                instructions = r2.cmdj(f"pdj {instruction_limit} @ 0x{address:x}") or []
            except (AttributeError, OSError, TypeError, ValueError, BrokenPipeError, RuntimeError):
                continue
            scanned_bytes += size
            scanned_instructions += len(instructions)
            for instruction in instructions:
                instruction_address = as_int(instruction.get("addr"))
                instruction_size = as_int(instruction.get("size"))
                encoded = instruction.get("bytes")
                try:
                    encoded_bytes = bytes.fromhex(encoded) if isinstance(encoded, str) else b""
                except ValueError:
                    continue
                if (
                    instruction_address is None
                    or instruction_size != _INDIRECT_IAT_CALL_SIZE
                    or instruction_address < address
                    or instruction_address + instruction_size > address + size
                    or len(encoded_bytes) != _INDIRECT_IAT_CALL_SIZE
                    or encoded_bytes[:2] != b"\xff\x15"
                    or not str(instruction.get("opcode", "")).lower().startswith("call")
                ):
                    continue
                operand = int.from_bytes(encoded_bytes[2:], "little", signed=is_x64)
                target = instruction_address + _INDIRECT_IAT_CALL_SIZE + operand if is_x64 else operand
                if target in iat_addresses:
                    return True
        return False

    @staticmethod
    def _allocate_stub(caves: list[CodeCave], cave_index: int, stub_size: int) -> tuple[int | None, int]:
        while cave_index < len(caves):
            cave = caves[cave_index]
            if cave.size >= stub_size:
                caves[cave_index] = CodeCave(
                    address=cave.address + stub_size,
                    size=cave.size - stub_size,
                    section=cave.section,
                    is_executable=cave.is_executable,
                )
                return cave.address, cave_index
            cave_index += 1
        return None, cave_index

    @staticmethod
    def _arm64_branch_target(address: int, instruction: int) -> int | None:
        if instruction & _ARM64_BRANCH_MASK != _ARM64_B:
            return None
        immediate = instruction & 0x03FFFFFF
        if immediate & 0x02000000:
            immediate -= 0x04000000
        return address + (immediate << 2)

    @staticmethod
    def _encode_arm64_branch(address: int, target: int, *, link: bool) -> bytes | None:
        displacement = target - address
        if displacement % _ARM64_INSTRUCTION_SIZE or not -(1 << 27) <= displacement < (1 << 27):
            return None
        opcode = _ARM64_BL if link else _ARM64_B
        instruction = opcode | ((displacement >> 2) & 0x03FFFFFF)
        return instruction.to_bytes(4, "little")

    @staticmethod
    def _arm64_cave_guard_is_safe(binary: Any, r2: Any, cave_start: int, cave_size: int) -> bool:
        branch_address = cave_start - _ARM64_INSTRUCTION_SIZE
        branch_bytes = binary.read_bytes(branch_address, _ARM64_INSTRUCTION_SIZE)
        if len(branch_bytes) != _ARM64_INSTRUCTION_SIZE:
            return False
        branch_word = int.from_bytes(branch_bytes, "little")
        branch_target = APIHashingPass._arm64_branch_target(branch_address, branch_word)
        cave_end = cave_start + cave_size
        if branch_target != cave_end:
            return False
        try:
            has_incoming_references = any(
                r2.cmdj(f"axtj @ 0x{address:x}") for address in range(cave_start, cave_end, _ARM64_INSTRUCTION_SIZE)
            )
        except (AttributeError, ValueError, OSError, BrokenPipeError, RuntimeError):
            return False
        return binary.read_bytes(branch_target, _ARM64_INSTRUCTION_SIZE) == _ARM64_RET and not has_incoming_references

    @staticmethod
    def _find_arm64_caves(
        binary: Any, min_size: int = _ARM64_STUB_SIZE, *, pe: bool = False, elf: bool = False
    ) -> list[CodeCave]:
        """Find branch-over, unreferenced ARM64 NOP sleds in supported text sections."""
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return []

        caves: list[CodeCave] = []
        sections = binary.get_sections()
        elf_load_segments = APIHashingPass._elf_aarch64_load_segments(binary) if elf else []
        if pe and any(str(section.get("name", "")).lower() in {".pdata", ".xdata"} for section in sections):
            return caves
        for section in sections:
            name = section.get("name", "")
            start = section.get("vaddr", 0)
            size = min(section.get("size", section.get("vsize", 0)), section.get("vsize", section.get("size", 0)))
            is_text = name == ".text" if pe or elf else name.endswith("__text")
            if "x" not in section.get("perm", "").lower() or not is_text or size < min_size + 4:
                continue
            data = binary.read_bytes(start, size)
            if len(data) != size:
                continue

            offset = 0
            while offset + 4 <= size:
                if int.from_bytes(data[offset : offset + _ARM64_INSTRUCTION_SIZE], "little") != _ARM64_NOP:
                    offset += _ARM64_INSTRUCTION_SIZE
                    continue
                run_start = offset
                while (
                    offset + _ARM64_INSTRUCTION_SIZE <= size
                    and int.from_bytes(data[offset : offset + _ARM64_INSTRUCTION_SIZE], "little") == _ARM64_NOP
                ):
                    offset += _ARM64_INSTRUCTION_SIZE
                run_size = offset - run_start
                if run_size < min_size or run_size > _ARM64_MAX_CAVE_SIZE or run_start < _ARM64_INSTRUCTION_SIZE:
                    continue

                cave_start = start + run_start
                if elf and not APIHashingPass._elf_aarch64_in_load_segment(
                    elf_load_segments, cave_start, run_size, executable=True
                ):
                    continue
                candidate_instructions = r2.cmdj(f"pdj {run_size // _ARM64_INSTRUCTION_SIZE} @ 0x{cave_start:x}") or []
                if APIHashingPass._arm64_cave_guard_is_safe(binary, r2, cave_start, run_size):
                    if len(candidate_instructions) != run_size // _ARM64_INSTRUCTION_SIZE or any(
                        instruction.get("reloc") is not False for instruction in candidate_instructions
                    ):
                        continue
                    caves.append(CodeCave(cave_start, run_size, name, True))
        return caves

    @staticmethod
    def _thumb_branch_target(address: int, instruction: int) -> int | None:
        if instruction & _ARMNT_BRANCH_MASK != _ARMNT_B_OPCODE:
            return None
        immediate = instruction & 0x07FF
        if immediate & 0x0400:
            immediate -= 0x0800
        return address + 4 + (immediate << 1)

    @staticmethod
    def _encode_thumb_branch(address: int, target: int, *, link: bool) -> bytes | None:
        displacement = target - (address + 4)
        if displacement % 2 or not -(1 << 24) <= displacement < (1 << 24):
            return None
        sign = (displacement >> 24) & 1
        imm25 = displacement & 0x1FFFFFF
        i1, i2 = (imm25 >> 23) & 1, (imm25 >> 22) & 1
        j1, j2 = 1 ^ i1 ^ sign, 1 ^ i2 ^ sign
        first = 0xF000 | (sign << 10) | ((imm25 >> 12) & 0x03FF)
        second = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | ((imm25 >> 1) & 0x07FF)
        return first.to_bytes(2, "little") + second.to_bytes(2, "little")

    @staticmethod
    def _find_armnt_caves(binary: Any, min_size: int = _ARMNT_MIN_CAVE_SIZE) -> list[CodeCave]:
        """Accept only Thumb NOP runs skipped by a direct branch and ending in BX LR."""
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return []
        caves: list[CodeCave] = []
        for section in binary.get_sections():
            name = str(section.get("name", ""))
            start = int(section.get("vaddr", 0))
            size = min(int(section.get("size", 0)), int(section.get("vsize", section.get("size", 0))))
            if name != ".text" or "x" not in str(section.get("perm", "")).lower():
                continue
            data = binary.read_bytes(start, size)
            if len(data) != size:
                continue
            offset = 2
            while offset + min_size + 2 <= size:
                branch = int.from_bytes(data[offset - 2 : offset], "little")
                if branch & _ARMNT_BRANCH_MASK != _ARMNT_B_OPCODE:
                    offset += 2
                    continue
                run_start = offset
                while data[offset : offset + 2] == _ARMNT_NOP and offset + 2 <= size:
                    offset += 2
                run_size = offset - run_start
                branch_address = start + run_start - 2
                cave_start = start + run_start
                cave_end = cave_start + run_size
                branch = int.from_bytes(data[run_start - 2 : run_start], "little")
                if (
                    run_size < min_size
                    or run_size > _ARMNT_MAX_CAVE_SIZE
                    or data[offset : offset + 2] != _ARMNT_RETURN
                    or APIHashingPass._thumb_branch_target(branch_address, branch) != cave_end
                ):
                    continue
                try:
                    if any(r2.cmdj(f"axtj @ 0x{address:x}") for address in range(cave_start, cave_end, 2)):
                        continue
                except (ValueError, OSError, BrokenPipeError, RuntimeError):
                    continue
                caves.append(CodeCave(cave_start, run_size, name, True))
        return caves

    @staticmethod
    def _find_pe_x64_caves(binary: Any, min_size: int = 1) -> list[CodeCave]:  # noqa: PLR0912
        """Accept only unreferenced .text NOP runs skipped by a rel32 jump to RET."""
        r2 = getattr(binary, "r2", None)
        if r2 is None:
            return []

        caves: list[CodeCave] = []
        for section in binary.get_sections():
            name = str(section.get("name", ""))
            start = int(section.get("vaddr", 0))
            size = min(int(section.get("size", 0)), int(section.get("vsize", section.get("size", 0))))
            if name != ".text" or "x" not in str(section.get("perm", "")).lower():
                continue

            data = binary.read_bytes(start, size)
            if len(data) != size:
                continue

            offset = _PE_X64_REL32_BRANCH_SIZE
            while offset < size:
                branch_offset = offset - _PE_X64_REL32_BRANCH_SIZE
                if data[branch_offset] != _PE_X64_BRANCH_OPCODE:
                    offset += 1
                    continue

                branch_displacement = int.from_bytes(data[branch_offset + 1 : offset], "little", signed=True)
                run_start = offset
                while offset < size and data[offset] == _PE_X64_NOP:
                    offset += 1
                run_size = offset - run_start
                if run_size == 0:
                    offset += 1
                    continue
                branch_address = start + branch_offset
                cave_start = start + run_start
                cave_end = cave_start + run_size
                if (
                    run_size < min_size
                    or run_size > _PE_X64_CAVE_MAX_SIZE
                    or offset >= size
                    or data[offset] != _PE_X64_RET
                    or branch_address + _PE_X64_REL32_BRANCH_SIZE + branch_displacement != cave_end
                ):
                    continue

                try:
                    xrefs = r2.cmdj("axlj")
                except (AttributeError, ValueError, OSError, BrokenPipeError, RuntimeError):
                    continue
                has_incoming_references = False
                if not isinstance(xrefs, list):
                    continue
                for xref in xrefs:
                    if not isinstance(xref, dict):
                        continue
                    target = _parse_xref_target(xref.get("to", xref.get("addr")))
                    if target is None:
                        continue
                    if cave_start <= target < cave_end:
                        has_incoming_references = True
                        break
                if not has_incoming_references:
                    caves.append(CodeCave(cave_start, run_size, name, True))
        return caves

    @staticmethod
    def _patch_armnt_call_sites(
        binary: Any,
        xrefs: list[dict[str, Any]],
        cave_address: int,
        write_journal: list[tuple[int, bytes]] | None = None,
    ) -> tuple[list[dict[str, str]], dict[str, Any]]:
        patched: list[dict[str, str]] = []
        unsupported = 0
        out_of_range = 0
        write_failed = 0
        for xref in xrefs:
            call_site = xref.get("from", 0)
            original = binary.read_bytes(call_site, _ARMNT_BRANCH_SIZE) if call_site else b""
            if len(original) != _ARMNT_BRANCH_SIZE:
                unsupported += 1
                continue
            first, second = int.from_bytes(original[:2], "little"), int.from_bytes(original[2:], "little")
            if (
                first & _ARMNT_BRANCH_MASK != _ARMNT_BL_FIRST_OPCODE
                or second & _ARMNT_BL_SECOND_MASK != _ARMNT_BL_SECOND_MASK
            ):
                unsupported += 1
                continue
            replacement = APIHashingPass._encode_thumb_branch(call_site, cave_address, link=True)
            if replacement is None:
                out_of_range += 1
            else:
                if write_journal is not None:
                    write_journal.append((call_site, original))
                try:
                    written = binary.write_bytes(call_site, replacement)
                    verified = binary.read_bytes(call_site, len(replacement)) == replacement
                except Exception:
                    written = verified = False
                if written and verified:
                    patched.append(
                        {
                            "address": hex(call_site),
                            "original_bytes": original.hex(),
                            "patched_bytes": replacement.hex(),
                        }
                    )
                else:
                    write_failed += 1
                    break
        diagnostics: dict[str, Any] = {"xref_count": len(xrefs)}
        if unsupported:
            diagnostics["unsupported_call"] = unsupported
        if out_of_range:
            diagnostics["out_of_range"] = out_of_range
        if write_failed:
            diagnostics["write_failed"] = write_failed
        return patched, diagnostics

    def _commit_armnt_hashed_import(
        self,
        binary: Any,
        imported: dict[str, Any],
        write_journal: list[tuple[int, bytes]],
        record_fields: dict[str, Any],
    ) -> bool:
        record_count = len(self._records)
        api_name = str(imported.get("name", "unknown"))
        try:
            record = self._record_mutation(
                function_address=None,
                start_address=record_fields["cave_address"],
                end_address=record_fields["cave_address"] + len(record_fields["stub"]),
                original_bytes=record_fields["original"],
                mutated_bytes=record_fields["stub"],
                original_disasm=f"import {imported.get('name')} @ 0x{imported.get('address', 0):x}",
                mutated_disasm=(
                    f"PEB module/export hash resolver; fallback to import thunk 0x{imported.get('address', 0):x}"
                ),
                mutation_kind="api_hashing",
                metadata={"patched_call_sites": record_fields["patched"]},
            )
            if self._validation_manager is None:
                return True
            outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
            if outcome.passed:
                return True
            self._rollback_hashed_import(binary, write_journal, api_name)
            del self._records[record_count:]
            return False
        except Exception as error:
            try:
                self._rollback_hashed_import(binary, write_journal, api_name)
            except Exception as rollback_error:
                raise rollback_error from error
            finally:
                del self._records[record_count:]
            raise

    def _apply_armnt_hashed_import(  # noqa: PLR0911, PLR0912
        self, binary: Any, imported: dict[str, Any], hash_value: int, caves: list[CodeCave], cave_index: int
    ) -> tuple[bool, int]:
        if imported.get("pe_fallback_verified") is not True:
            logger.warning(
                "Skipping ARMNT API hashing for %s: original import thunk was not verified", imported.get("name")
            )
            return False, cave_index
        try:
            algorithm = self.hash_algorithm if self.hash_algorithm in HASH_ALGORITHMS else "ror13"
            module_name = str(imported.get("dll", ""))
            if not module_name or module_name.lower() == "unknown":
                raise ValueError("import module name is unavailable")
            stub_size = len(_assemble_pe_armnt_resolver(hash_value, algorithm, module_name, imported["address"]))
        except (AttributeError, KeyError, OSError, TypeError, ValueError, RuntimeError) as error:
            logger.warning(
                "Skipping ARMNT API hashing for %s: resolver preflight failed (%s)", imported.get("name"), error
            )
            return False, cave_index
        allocation_size = stub_size + _ARMNT_ASSEMBLER_ALIGNMENT_MARGIN
        cave_address, cave_index = self._allocate_stub(caves, cave_index, allocation_size)
        if cave_address is None or cave_address % 2:
            return False, cave_index
        try:
            stub = _assemble_pe_armnt_resolver(
                hash_value,
                algorithm,
                module_name,
                imported["address"],
                cave_address,
            )
        except (RuntimeError, ValueError) as error:
            logger.warning(
                "Skipping ARMNT API hashing for %s: resolver assembly failed (%s)", imported.get("name"), error
            )
            return False, cave_index
        if len(stub) > allocation_size:
            logger.error(
                "Skipping ARMNT API hashing for %s: resolver exceeds its preflight allocation", imported.get("name")
            )
            return False, cave_index
        stub_size = len(stub)
        original = binary.read_bytes(cave_address, stub_size)
        if len(original) != stub_size:
            return False, cave_index
        write_journal = [(cave_address, original)]
        try:
            stub_written = binary.write_bytes(cave_address, stub)
            stub_verified = binary.read_bytes(cave_address, stub_size) == stub
        except Exception:
            self._rollback_hashed_import(binary, write_journal, str(imported.get("name", "unknown")))
            raise
        if not stub_written or not stub_verified:
            self._rollback_hashed_import(binary, write_journal, str(imported.get("name", "unknown")))
            logger.warning("Skipping ARMNT API hashing for %s: resolver write was not verified", imported.get("name"))
            return False, cave_index
        try:
            xrefs, diagnostics = self._find_import_xrefs(binary, imported)
            patched, lookup = self._patch_armnt_call_sites(binary, xrefs, cave_address, write_journal)
        except Exception:
            self._rollback_hashed_import(binary, write_journal, str(imported.get("name", "unknown")))
            raise
        diagnostics.update(lookup)
        if diagnostics.get("write_failed"):
            self._rollback_hashed_import(binary, write_journal, str(imported.get("name", "unknown")))
            logger.warning(
                "Skipping ARMNT API hashing for %s: a call-site write could not be verified", imported.get("name")
            )
            return False, cave_index
        if not patched:
            self._rollback_hashed_import(binary, write_journal, str(imported.get("name", "unknown")))
            logger.warning(
                "Skipping ARMNT API hashing for %s: no patchable call sites (%s)",
                imported.get("name"),
                diagnostics,
            )
            return False, cave_index
        if not self._commit_armnt_hashed_import(
            binary,
            imported,
            write_journal,
            {"cave_address": cave_address, "stub": stub, "original": original, "patched": patched},
        ):
            return False, cave_index
        return True, cave_index

    @staticmethod
    def _build_arm64_stub(hash_value: int, plt_address: int, cave_address: int) -> bytes | None:
        branch = APIHashingPass._encode_arm64_branch(cave_address + 8, plt_address, link=False)
        if branch is None:
            return None
        low = hash_value & 0xFFFF
        high = (hash_value >> 16) & 0xFFFF
        movz_w16 = 0x52800010 | (low << 5)
        movk_w16 = 0x72A00010 | (high << 5)
        return movz_w16.to_bytes(4, "little") + movk_w16.to_bytes(4, "little") + branch

    @staticmethod
    def _write_verified_bytes(binary: Any, address: int, replacement: bytes) -> bool:
        """Write bytes and require exact readback before accepting the mutation."""
        try:
            return bool(binary.write_bytes(address, replacement)) and (
                binary.read_bytes(address, len(replacement)) == replacement
            )
        except Exception as error:
            logger.debug("API hashing write verification failed at 0x%x: %s", address, error)
            return False

    @staticmethod
    def _patch_arm64_call_sites(
        binary: Any,
        xrefs: list[dict[str, Any]],
        cave_address: int,
        *,
        require_no_reloc: bool = False,
        write_journal: list[tuple[int, bytes]] | None = None,
    ) -> tuple[list[dict[str, str]], dict[str, Any]]:
        patched_sites: list[dict[str, str]] = []
        unsupported = 0
        out_of_range = 0
        write_failed = 0
        for xref in xrefs:
            call_site = xref.get("from", 0)
            original_call = binary.read_bytes(call_site, _ARM64_INSTRUCTION_SIZE) if call_site else b""
            if len(original_call) != _ARM64_INSTRUCTION_SIZE:
                unsupported += 1
                continue
            original_word = int.from_bytes(original_call, "little")
            if original_word & _ARM64_BRANCH_MASK != _ARM64_BL:
                unsupported += 1
                continue
            if require_no_reloc:
                instructions = binary.r2.cmdj(f"pdj 1 @ 0x{call_site:x}") if binary.r2 is not None else []
                if len(instructions or []) != 1 or instructions[0].get("reloc") is not False:
                    unsupported += 1
                    continue
            patched_call = APIHashingPass._encode_arm64_branch(call_site, cave_address, link=True)
            if patched_call is None:
                out_of_range += 1
                continue
            if write_journal is not None:
                write_journal.append((call_site, original_call))
            if APIHashingPass._write_verified_bytes(binary, call_site, patched_call):
                patched_sites.append(
                    {
                        "address": hex(call_site),
                        "original_bytes": original_call.hex(),
                        "patched_bytes": patched_call.hex(),
                    }
                )
            else:
                write_failed += 1
                break
        diagnostics: dict[str, Any] = {"xref_count": len(xrefs)}
        if unsupported:
            diagnostics["unsupported_call"] = unsupported
        if out_of_range:
            diagnostics["out_of_range"] = out_of_range
        if write_failed:
            diagnostics["write_failed"] = write_failed
        return patched_sites, diagnostics

    def _apply_arm64_hashed_import(
        self,
        binary: Any,
        imported: dict[str, Any],
        hash_value: int,
        caves: list[CodeCave],
        cave_index: int,
    ) -> tuple[bool, int]:
        api_name = imported.get("name", "")
        plt_address = imported.get("address", 0)
        cave_address, cave_index = self._allocate_stub(caves, cave_index, _ARM64_STUB_SIZE)
        if cave_address is None or cave_address % 4:
            logger.warning("Skipping ARM64 API hashing for %s: no aligned __text NOP cave is available", api_name)
            return False, cave_index
        stub_bytes = self._build_arm64_stub(hash_value, plt_address, cave_address)
        original_cave = binary.read_bytes(cave_address, _ARM64_STUB_SIZE)
        if stub_bytes is None or len(original_cave) != _ARM64_STUB_SIZE:
            logger.warning("Skipping ARM64 API hashing for %s: trampoline is out of range or unreadable", api_name)
            return False, cave_index
        write_journal = [(cave_address, original_cave)]
        record_count = len(self._records)

        def rollback() -> None:
            try:
                self._rollback_hashed_import(binary, write_journal, str(api_name))
            finally:
                del self._records[record_count:]

        if not self._write_verified_bytes(binary, cave_address, stub_bytes):
            rollback()
            logger.warning("Skipping ARM64 API hashing for %s: trampoline write was not verified", api_name)
            return False, cave_index

        try:
            xrefs, lookup_diagnostics = self._find_import_xrefs(binary, imported)
            patched_sites, diagnostics = self._patch_arm64_call_sites(
                binary,
                xrefs,
                cave_address,
                require_no_reloc=self._is_pe_arm64(binary),
                write_journal=write_journal,
            )
            diagnostics.update(lookup_diagnostics)
            if diagnostics.get("write_failed") or not patched_sites:
                rollback()
                logger.warning(
                    "Skipping ARM64 API hashing for %s: call-site writes were not committed (%s)",
                    api_name,
                    diagnostics,
                )
                return False, cave_index

            record = self._record_mutation(
                function_address=None,
                start_address=cave_address,
                end_address=cave_address + _ARM64_STUB_SIZE,
                original_bytes=original_cave,
                mutated_bytes=stub_bytes,
                original_disasm=f"import {api_name} @ 0x{plt_address:x}",
                mutated_disasm=f"movz/movk w16, 0x{hash_value:08x}; b 0x{plt_address:x}",
                mutation_kind="api_hashing",
                metadata={"patched_call_sites": patched_sites},
            )
            if self._validation_manager is not None:
                outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
                if not outcome.passed:
                    rollback()
                    return False, cave_index
        except Exception:
            rollback()
            raise
        return True, cave_index

    @staticmethod
    def _build_stub(
        api_name: str,
        hash_value: int,
        plt_address: int,
        cave_address: int,
        *,
        preserve_rax: bool = False,
    ) -> bytes | None:
        stub_size = 11 if preserve_rax else 10
        jump_offset = plt_address - (cave_address + stub_size)
        if not _SIGNED_32_MIN <= jump_offset <= _SIGNED_32_MAX:
            logger.debug(f"Stub jump offset out of range for {api_name} (cave 0x{cave_address:x})")
            return None
        if preserve_rax:
            # RAX carries the System V variadic vector-argument count in AL.
            load_hash = b"\x41\xbb" + (hash_value & 0xFFFFFFFF).to_bytes(4, "little")
        else:
            load_hash = b"\xb8" + (hash_value & 0xFFFFFFFF).to_bytes(4, "little")
        return load_hash + b"\xe9" + jump_offset.to_bytes(4, "little", signed=True)

    @staticmethod
    def _find_xrefs(binary: Any, plt_address: int) -> tuple[list[dict[str, Any]], dict[str, str]]:
        if binary.r2 is None:
            return [], {"xref_lookup": "unavailable"}
        try:
            return binary.r2.cmdj(f"axtj @ {plt_address}") or [], {"xref_lookup": "ok"}
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as error:
            return [], {"xref_lookup": "failed", "xref_error_type": type(error).__name__}

    @staticmethod
    def _find_import_xrefs(binary: Any, imported: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, str]]:
        xrefs: list[dict[str, Any]] = []
        lookup_diagnostics = {"xref_lookup": "unavailable"}
        for address in imported.get("xref_addresses", [imported.get("address", 0)]):
            current_xrefs, diagnostics = APIHashingPass._find_xrefs(binary, address)
            xrefs.extend(current_xrefs)
            if diagnostics.get("xref_lookup") == "ok" or (
                lookup_diagnostics.get("xref_lookup") != "ok" and diagnostics.get("xref_lookup") == "failed"
            ):
                lookup_diagnostics = diagnostics
        xrefs.extend({"from": site, "type": "CALL"} for site in imported.get("pe_verified_call_sites", []))
        return list({xref.get("from"): xref for xref in xrefs}.values()), lookup_diagnostics

    @staticmethod
    def _patchable_call_size(call: bytes) -> tuple[int | None, str]:
        for opcode, size in ((b"\xe8", _RELATIVE_CALL_SIZE), (b"\xff\x15", _INDIRECT_IAT_CALL_SIZE)):
            if call.startswith(opcode):
                return (size if len(call) >= size else None), "unreadable_call"
        return None, "unsupported_opcode"

    @staticmethod
    def _disable_pe_callsite_base_relocation(
        binary: Any,
        call_site: int,
        pe_relocations: tuple[int, int, int],
        write_journal: list[tuple[int, bytes]],
    ) -> tuple[dict[str, str] | None, bool]:
        image_base, relocation_rva, relocation_size = pe_relocations
        if not relocation_rva or not relocation_size:
            return None, True
        call_site_rva = call_site - image_base if call_site >= image_base else call_site
        r2_address_bias = call_site - call_site_rva
        relocation_address = r2_address_bias + relocation_rva
        try:
            relocation_data = binary.read_bytes(relocation_address, relocation_size)
            if len(relocation_data) != relocation_size:
                raise ValueError("could not read the complete PE base-relocation directory")
            relocation = find_pe32_relocation_entry(relocation_data, relocation_rva, call_site_rva + 2)
            if relocation is None:
                return None, True
            entry_rva, original_entry = relocation
            entry_address = r2_address_bias + entry_rva
            if binary.read_bytes(entry_address, 2) != original_entry:
                raise ValueError("PE base-relocation entry changed during patching")
            patched_entry = disable_pe32_relocation_entry(original_entry)
            write_journal.append((entry_address, original_entry))
            if (
                not binary.write_bytes(entry_address, patched_entry)
                or binary.read_bytes(entry_address, 2) != patched_entry
            ):
                raise RuntimeError("could not verify the disabled PE base-relocation entry")
            return {
                "address": hex(entry_address),
                "original_bytes": original_entry.hex(),
                "patched_bytes": patched_entry.hex(),
            }, True
        except (OSError, RuntimeError, ValueError) as error:
            logger.warning(
                "Skipping PE x86 API hashing at 0x%x: base-relocation update failed (%s)",
                call_site,
                type(error).__name__,
            )
            return None, False

    @staticmethod
    def _patch_call_sites(  # noqa: PLR0912, PLR0915
        binary: Any,
        xrefs: list[dict[str, Any]],
        cave_address: int,
        write_journal: list[tuple[int, bytes]],
        *,
        pe_relocations: tuple[int, int, int] | None = None,
    ) -> tuple[list[dict[str, str]], dict[str, Any]]:
        patched_sites = []
        skipped: dict[str, int] = {}
        opcode_prefix_counts: dict[str, int] = {}
        for xref in xrefs:
            call_site = xref.get("from", 0)
            if not call_site:
                skipped["missing_address"] = skipped.get("missing_address", 0) + 1
                continue
            original_call = binary.read_bytes(call_site, 6)
            if not original_call:
                skipped["unreadable_call"] = skipped.get("unreadable_call", 0) + 1
                continue
            call_size, diagnostic = APIHashingPass._patchable_call_size(original_call)
            if call_size is None:
                skipped[diagnostic] = skipped.get(diagnostic, 0) + 1
                if diagnostic == "unsupported_opcode":
                    opcode_prefix = original_call[:2] if original_call.startswith(b"\xff") else original_call[:1]
                    prefix = opcode_prefix.hex()
                    opcode_prefix_counts[prefix] = opcode_prefix_counts.get(prefix, 0) + 1
                continue
            call_opcode = b"\xe8" if call_size == _RELATIVE_CALL_SIZE else b"\x2e\xe8"
            new_offset = cave_address - (call_site + call_size)
            if not _SIGNED_32_MIN <= new_offset <= _SIGNED_32_MAX:
                skipped["out_of_range"] = skipped.get("out_of_range", 0) + 1
                logger.debug(f"Call-site offset out of range for call at 0x{call_site:x}")
                continue
            relocation_metadata = None
            if pe_relocations is not None and original_call.startswith(b"\xff\x15"):
                relocation_metadata, relocation_ok = APIHashingPass._disable_pe_callsite_base_relocation(
                    binary, call_site, pe_relocations, write_journal
                )
                if not relocation_ok:
                    skipped["write_failed"] = skipped.get("write_failed", 0) + 1
                    break
            patched_call = call_opcode + new_offset.to_bytes(4, "little", signed=True)
            write_journal.append((call_site, original_call[:call_size]))
            try:
                write_succeeded = binary.write_bytes(call_site, patched_call)
                write_verified = binary.read_bytes(call_site, len(patched_call)) == patched_call
            except Exception:
                write_succeeded = write_verified = False
            if write_succeeded and write_verified:
                call_metadata = {
                    "address": hex(call_site),
                    "original_bytes": original_call[:call_size].hex(),
                    "patched_bytes": patched_call.hex(),
                }
                if relocation_metadata is not None:
                    call_metadata["relocation_address"] = relocation_metadata["address"]
                    call_metadata["relocation_original_bytes"] = relocation_metadata["original_bytes"]
                    call_metadata["relocation_patched_bytes"] = relocation_metadata["patched_bytes"]
                patched_sites.append(call_metadata)
            else:
                skipped["write_failed"] = skipped.get("write_failed", 0) + 1
                break
        diagnostics: dict[str, Any] = {"xref_count": len(xrefs), **skipped}
        if opcode_prefix_counts:
            diagnostics["unsupported_opcode_prefixes"] = opcode_prefix_counts
        return patched_sites, diagnostics

    def _apply_elf_x86_64_hash_dispatch(  # noqa: PLR0911, PLR0912, PLR0915
        self, binary: Any, imports: list[dict[str, Any]], caves: list[CodeCave]
    ) -> dict[str, Any]:
        """Resolve imported call targets through a runtime hash-to-PLT table."""
        grouped: dict[int, dict[str, Any]] = {}
        collision_hashes: set[int] = set()
        for imported in imports:
            api_name = str(imported.get("name", ""))
            target = imported.get("address")
            hash_value = self._hash_known_api(api_name)
            if hash_value is None or not isinstance(target, int) or target <= 0:
                continue
            current = grouped.get(hash_value)
            if current is None:
                current = {"name": api_name, "target": target, "xrefs": []}
                grouped[hash_value] = current
            elif current["name"].lower() != api_name.lower() or current["target"] != target:
                collision_hashes.add(hash_value)
                continue
            xrefs, _diagnostics = self._find_xrefs(binary, target)
            current["xrefs"].extend(xrefs)

        for hash_value in collision_hashes:
            grouped.pop(hash_value, None)

        bindings = sorted(grouped.items())
        if not bindings:
            return {
                "imports_found": len(imports),
                "imports_hashed": 0,
                "imports_skipped": len(imports),
                "hash_algorithm": self.hash_algorithm,
                "architecture": "x64",
                "resolver": "runtime_hash_dispatch",
            }

        dispatch_size = 19 * len(bindings) + 44
        cave_address, _cave_index = self._allocate_stub(caves, 0, dispatch_size)
        if cave_address is None:
            logger.warning("Skipping ELF x86-64 API hashing: no executable cave can hold its hash dispatcher")
            return {
                "imports_found": len(imports),
                "imports_hashed": 0,
                "imports_skipped": len(imports),
                "hash_algorithm": self.hash_algorithm,
                "architecture": "x64",
                "resolver": "runtime_hash_dispatch",
            }

        try:
            stub, entry_addresses = _build_elf_x64_hash_dispatcher(
                cave_address,
                [(hash_value, int(imported["target"])) for hash_value, imported in bindings],
            )
        except ValueError as error:
            logger.warning("Skipping ELF x86-64 API hashing: dispatcher preflight failed (%s)", error)
            return {
                "imports_found": len(imports),
                "imports_hashed": 0,
                "imports_skipped": len(imports),
                "hash_algorithm": self.hash_algorithm,
                "architecture": "x64",
                "resolver": "runtime_hash_dispatch",
            }

        original_cave = binary.read_bytes(cave_address, len(stub))
        if len(original_cave) != len(stub):
            logger.warning("Skipping ELF x86-64 API hashing: dispatcher cave is unreadable")
            return {
                "imports_found": len(imports),
                "imports_hashed": 0,
                "imports_skipped": len(imports),
                "hash_algorithm": self.hash_algorithm,
                "architecture": "x64",
                "resolver": "runtime_hash_dispatch",
            }

        write_journal: list[tuple[int, bytes]] = [(cave_address, original_cave)]
        try:
            if not binary.write_bytes(cave_address, stub) or binary.read_bytes(cave_address, len(stub)) != stub:
                self._rollback_hashed_import(binary, write_journal, "ELF x86-64 dispatcher")
                return {
                    "imports_found": len(imports),
                    "imports_hashed": 0,
                    "imports_skipped": len(imports),
                    "hash_algorithm": self.hash_algorithm,
                    "architecture": "x64",
                    "resolver": "runtime_hash_dispatch",
                }

            patched_imports: list[dict[str, Any]] = []
            all_patched_sites: list[dict[str, str]] = []
            for entry_address, (hash_value, imported) in zip(entry_addresses, bindings, strict=True):
                patched_sites, diagnostics = self._patch_call_sites(
                    binary, imported["xrefs"], entry_address, write_journal
                )
                if diagnostics.get("write_failed"):
                    self._rollback_hashed_import(binary, write_journal, str(imported["name"]))
                    logger.warning(
                        "Skipping ELF x86-64 API hashing: call-site write could not be verified for %s",
                        imported["name"],
                    )
                    return {
                        "imports_found": len(imports),
                        "imports_hashed": 0,
                        "imports_skipped": len(imports),
                        "hash_algorithm": self.hash_algorithm,
                        "architecture": "x64",
                        "resolver": "runtime_hash_dispatch",
                    }
                if patched_sites:
                    all_patched_sites.extend(patched_sites)
                    patched_imports.append({"name": imported["name"], "hash": hash_value})

            if not all_patched_sites:
                self._rollback_hashed_import(binary, write_journal, "ELF x86-64 dispatcher")
                logger.warning("Skipping ELF x86-64 API hashing: no patchable call sites were found")
                return {
                    "imports_found": len(imports),
                    "imports_hashed": 0,
                    "imports_skipped": len(imports),
                    "hash_algorithm": self.hash_algorithm,
                    "architecture": "x64",
                    "resolver": "runtime_hash_dispatch",
                }
        except Exception:
            self._rollback_hashed_import(binary, write_journal, "ELF x86-64 dispatcher")
            raise

        self._record_mutation(
            function_address=None,
            start_address=cave_address,
            end_address=cave_address + len(stub),
            original_bytes=original_cave,
            mutated_bytes=stub,
            original_disasm="ELF imported calls through original PLT entries",
            mutated_disasm="runtime hash dispatch to original PLT entries",
            mutation_kind="api_hashing",
            metadata={"dispatch_hashes": patched_imports, "patched_call_sites": all_patched_sites},
        )
        hashed_count = len(patched_imports)
        return {
            "imports_found": len(imports),
            "imports_hashed": hashed_count,
            "imports_skipped": len(imports) - hashed_count,
            "hash_algorithm": self.hash_algorithm,
            "architecture": "x64",
            "resolver": "runtime_hash_dispatch",
        }

    @staticmethod
    def _restore_hashed_import_writes(binary: Any, originals: list[tuple[int, bytes]]) -> bool:
        """Restore and verify every modified region in reverse write order."""
        restored = True
        for address, original in reversed(originals):
            try:
                binary.write_bytes(address, original)
            except Exception:
                restored = False
            try:
                restored = binary.read_bytes(address, len(original)) == original and restored
            except Exception:
                restored = False
        return restored

    def _rollback_hashed_import(
        self,
        binary: Any,
        originals: list[tuple[int, bytes]],
        api_name: str,
    ) -> None:
        if not self._restore_hashed_import_writes(binary, originals):
            logger.critical("API hashing rollback could not be verified for %s; binary must not be saved", api_name)
            raise MutationRollbackError(
                f"API hashing rollback could not be verified for {api_name}; binary must not be saved"
            )

    def _apply_hashed_import(  # noqa: PLR0911, PLR0912, PLR0915
        self, binary: Any, imported: dict[str, Any], hash_value: int, caves: list[CodeCave], cave_index: int
    ) -> tuple[bool, int]:
        arch_info = binary.get_arch_info() if hasattr(binary, "get_arch_info") else {}
        arch = str(arch_info.get("arch", "")).lower()
        preserve_rax = arch in {"x86", "i386", "amd64", "x86_64"} and arch_info.get("bits") == _X86_64_BITS
        api_name = imported.get("name", "")
        plt_address = imported.get("address", 0)
        pe_header = None
        binary_path = getattr(binary, "path", None)
        if binary_path is not None:
            try:
                pe_header = read_pe_header(binary_path)
            except (OSError, TypeError, ValueError):
                pe_header = None
        pe_machine = (pe_header or {}).get("machine")
        resolver_arch = None
        if isinstance(pe_machine, int):
            resolver_arch = {_PE_AMD64_MACHINE: "x64", _PE_I386_MACHINE: "x86"}.get(pe_machine)
        fallback_rva = 0
        image_base = None
        if resolver_arch is not None:
            image_base = (pe_header or {}).get("image_base")
            characteristics = (pe_header or {}).get("characteristics")
            if not isinstance(characteristics, int) or characteristics & _IMAGE_FILE_DLL:
                logger.warning("Skipping API hashing for %s: PE DLL fallback is not supported", api_name)
                return False, cave_index
            if imported.get("pe_fallback_verified") is not True:
                logger.warning("Skipping API hashing for %s: original PE import thunk was not verified", api_name)
                return False, cave_index
            if not isinstance(image_base, int) or image_base <= 0 or not isinstance(plt_address, int):
                logger.warning("Skipping API hashing for %s: PE image base is unavailable", api_name)
                return False, cave_index
            # r2 maps PE images with a zero base on some platforms, so a
            # verified thunk can already be reported as an RVA. Preserve
            # normal PE VAs by subtracting ImageBase only when it is present.
            fallback_rva = plt_address if plt_address < image_base else plt_address - image_base
            if not 0 <= fallback_rva <= _PE_IMAGE_RVA_MAX:
                logger.warning("Skipping API hashing for %s: PE fallback thunk is outside the image", api_name)
                return False, cave_index
        resolver_bytes = None
        if resolver_arch is not None:
            algorithm = self.hash_algorithm if self.hash_algorithm in HASH_ALGORITHMS else "ror13"
            resolver_bytes = _assemble_pe_resolver_stub(
                resolver_arch,
                hash_value,
                algorithm,
                str(imported.get("dll", "kernel32.dll")),
                fallback_rva,
                fallback_is_iat=bool(imported.get("pe_fallback_is_iat", False)),
            )
        pe_relocations = None
        if resolver_arch == "x86" and isinstance(image_base, int):
            pe_relocations = (
                image_base,
                int((pe_header or {}).get("base_relocation_rva", 0)),
                int((pe_header or {}).get("base_relocation_size", 0)),
            )
        stub_size = len(resolver_bytes) if resolver_bytes is not None else (11 if preserve_rax else 10)
        cave_address, cave_index = self._allocate_stub(caves, cave_index, stub_size)
        if cave_address is None:
            logger.warning("Skipping API hashing for %s: no executable code cave is available", api_name)
            return False, cave_index
        stub_bytes = (
            resolver_bytes
            if resolver_bytes is not None
            else self._build_stub(api_name, hash_value, plt_address, cave_address, preserve_rax=preserve_rax)
        )
        if stub_bytes is None:
            return False, cave_index
        original_cave = binary.read_bytes(cave_address, stub_size)
        if len(original_cave) != stub_size:
            logger.debug(f"Skipping API hashing for {api_name}: cannot read cave bytes at 0x{cave_address:x}")
            return False, cave_index
        write_journal = [(cave_address, original_cave)]
        try:
            stub_written = binary.write_bytes(cave_address, stub_bytes)
            stub_verified = binary.read_bytes(cave_address, len(stub_bytes)) == stub_bytes
        except Exception:
            self._rollback_hashed_import(binary, write_journal, api_name)
            raise
        if not stub_written or not stub_verified:
            self._rollback_hashed_import(binary, write_journal, api_name)
            logger.warning("Skipping API hashing for %s: failed to write its resolver stub", api_name)
            return False, cave_index
        try:
            xrefs, lookup_diagnostics = self._find_import_xrefs(binary, imported)
            patched_sites, diagnostics = self._patch_call_sites(
                binary, xrefs, cave_address, write_journal, pe_relocations=pe_relocations
            )
        except Exception:
            self._rollback_hashed_import(binary, write_journal, api_name)
            raise
        diagnostics.update(lookup_diagnostics)
        if diagnostics.get("write_failed"):
            self._rollback_hashed_import(binary, write_journal, api_name)
            logger.warning("Skipping API hashing for %s: a call-site write could not be verified", api_name)
            return False, cave_index
        if not patched_sites:
            self._rollback_hashed_import(binary, write_journal, api_name)
            logger.warning(
                "Skipping API hashing for %s: no patchable call sites were found (%s)", api_name, diagnostics
            )
            return False, cave_index
        record_count = len(self._records)
        record = self._record_mutation(
            function_address=None,
            start_address=cave_address,
            end_address=cave_address + stub_size,
            original_bytes=original_cave,
            mutated_bytes=stub_bytes,
            original_disasm=f"import {api_name} @ 0x{plt_address:x}",
            mutated_disasm=(
                f"PEB export resolver ({resolver_arch}, {self.hash_algorithm}) by hash 0x{hash_value:08x}"
                if resolver_bytes is not None
                else (
                    f"mov r11d, 0x{hash_value:08x}; jmp 0x{plt_address:x}"
                    if preserve_rax
                    else f"mov eax, 0x{hash_value:08x}; jmp 0x{plt_address:x}"
                )
            ),
            mutation_kind="api_hashing",
            metadata={"patched_call_sites": patched_sites},
        )
        if self._validation_manager is not None:
            try:
                outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
            except Exception:
                try:
                    self._rollback_hashed_import(binary, write_journal, str(api_name))
                finally:
                    del self._records[record_count:]
                raise
            if not outcome.passed:
                try:
                    self._rollback_hashed_import(binary, write_journal, str(api_name))
                finally:
                    del self._records[record_count:]
                return False, cave_index
        logger.debug(f"Hashed {api_name} -> 0x{hash_value:08X} ({len(patched_sites)} call sites patched)")
        return True, cave_index

    def apply(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
        """
        Apply API hashing mutation.

        For each hashable import, writes a small trampoline stub to a code
        cave that stores the hash as an immediate value before jumping to
        the original PLT entry. Call sites are patched to go through the
        trampoline, obscuring direct PLT references in static analysis.
        """
        self._reset_random()
        logger.info("Applying API hashing mutation")

        arm64_macho = self._is_macho_arm64(binary)
        i386_macho = self._is_macho_i386(binary)
        arm32_macho_slice = self._is_macho_arm32_slice(binary)
        arm32_macho = self._is_macho_arm32(binary)
        arm64_pe = self._is_pe_arm64(binary)
        armnt_pe = self._is_pe_armnt(binary)
        arm64_elf = self._is_elf_aarch64(binary)
        elf_x86_64 = self._is_elf_x86_64(binary)
        arm32_elf_slice = self._is_elf_arm32_slice(binary)
        arm32_elf = self._is_elf_arm32(binary)
        imports = self._find_imports(binary)
        hashed_count = 0
        skipped_count = 0

        if arm32_macho_slice and not arm32_macho:
            return {
                "imports_found": len(imports),
                "imports_hashed": 0,
                "imports_skipped": len(imports),
                "reason": "unsupported Mach-O ARM32 file type",
            }

        if arm32_elf_slice and not arm32_elf:
            return {
                "imports_found": 0,
                "imports_hashed": 0,
                "imports_skipped": 0,
                "reason": "unsupported ELF32 ARM file type or load bias",
            }

        if arm32_macho:
            caves = []
        elif arm64_macho or arm64_pe or arm64_elf:
            caves = self._find_arm64_caves(binary, pe=arm64_pe, elf=arm64_elf)
        elif armnt_pe:
            caves = self._find_armnt_caves(binary)
        elif self._is_pe_x64(binary):
            caves = self._find_pe_x64_caves(binary)
        else:
            caves = CaveFinder(binary).find_caves()
        cave_idx = 0

        if self._session is not None:
            self._create_mutation_checkpoint("api_hashing")

        if arm32_macho:
            return self._apply_macho_arm32_hashed_imports(binary, imports)

        if arm32_elf:
            return self._apply_elf_arm32_hashed_imports(binary, imports)

        if elf_x86_64:
            return self._apply_elf_x86_64_hash_dispatch(binary, imports, caves)

        for imp in imports:
            api_name = imp.get("name", "")
            plt_addr = imp.get("address", 0)
            if plt_addr == 0:
                continue

            hash_value = self._hash_known_api(api_name)
            if hash_value is None:
                skipped_count += 1
                continue

            if arm64_macho or arm64_pe or arm64_elf:
                applied, cave_idx = self._apply_arm64_hashed_import(binary, imp, hash_value, caves, cave_idx)
            elif armnt_pe:
                applied, cave_idx = self._apply_armnt_hashed_import(binary, imp, hash_value, caves, cave_idx)
            else:
                applied, cave_idx = self._apply_hashed_import(binary, imp, hash_value, caves, cave_idx)
            if applied:
                hashed_count += 1
            else:
                skipped_count += 1

        reported_arch = self.arch
        if arm64_macho or arm64_pe or arm64_elf:
            reported_arch = "arm64"
        elif armnt_pe:
            reported_arch = "armnt"
        elif i386_macho:
            reported_arch = "x86"

        return {
            "imports_found": len(imports),
            "imports_hashed": hashed_count,
            "imports_skipped": skipped_count,
            "hash_algorithm": self.hash_algorithm,
            "architecture": reported_arch,
        }

    def get_api_hashes(self) -> dict[str, int]:
        """Get hashes for all APIs in the list."""
        return {api: self._hash_api(api) for api in self.api_list}

    def generate_hash_table(self) -> str:
        """Generate C-style hash table for all known APIs."""
        lines = ["// API Hash Table", f"// Algorithm: {self.hash_algorithm}", ""]
        lines.append("static struct {")
        lines.append("    uint32_t hash;")
        lines.append("    const char *name;")
        lines.append("} api_hashes[] = {")

        for api in sorted(self.api_list):
            h = self._hash_api(api)
            lines.append(f'    {{ 0x{h:08X}, "{api}" }},')

        lines.append("};")
        return "\n".join(lines)
