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
from typing import Any

from r2morph.mutations import api_hashing_hashes as _hashes
from r2morph.mutations.api_hashing_resolvers import (
    generate_resolve_function as _generate_resolve_function,
)
from r2morph.mutations.api_hashing_resolvers import (
    generate_resolver_x64 as _generate_resolver_x64,
)
from r2morph.mutations.api_hashing_resolvers import (
    generate_resolver_x86 as _generate_resolver_x86,
)
from r2morph.mutations.base import MutationPass
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.relocations.cave_finder import CaveFinder, CodeCave

logger = logging.getLogger(__name__)

_SIGNED_32_MIN = -(1 << 31)
_SIGNED_32_MAX = (1 << 31) - 1
_RELATIVE_CALL_SIZE = 5
_INDIRECT_IAT_CALL_SIZE = 6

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


class APIHashingPass(MutationPass):
    """
    Mutation pass that replaces direct imports with hash-based resolution.

    Transforms:
        call [imp_CreateFileA]

    Into:
        mov rcx, 0xHASH
        call resolve_api_hash
        call rax

    This evades import table analysis by hiding API names.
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
            architectures=("x86_64", "x86"),
            validators=("structural",),
            stability="experimental",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("Mach-O", "x86_64"),
                ("PE", "x86_64"),
                ("PE", "x86"),
            ),
            notes=(
                "replaces import table entries with hash resolution",
                "generates hash lookup stubs",
                "supports ROR13, ROR7, DJB2, FNV1a, CRC32",
                "Mach-O support is limited to x86_64; x86 Mach-O is not supported",
                "PE x86/x86_64 support requires a verified import jump thunk",
            ),
        )

    def _hash_api(self, api_name: str) -> int:
        """Hash an API name using the configured algorithm."""
        algo = HASH_ALGORITHMS.get(self.hash_algorithm, hash_ror13)
        return algo(api_name)

    def _find_imports(self, binary: Any) -> list[dict[str, Any]]:
        """Find import entries in the binary."""
        imports: list[dict[str, Any]] = []

        try:
            r2 = binary.r2
            if r2 is None:
                return imports

            binary_info = (r2.cmdj("ij") or {}).get("bin") or {}
            binary_type = binary_info.get("bintype")
            pe_header = read_pe_header(binary.path) if binary_type == "pe" else None
            import_data = r2.cmdj("iij") or []

            for imp in import_data:
                name = imp.get("name", "")
                addr = imp.get("plt", imp.get("addr", 0))
                xref_addresses = [addr]
                if binary_type == "pe" and addr and self._hash_known_api(name) is not None:
                    iat_address = addr
                    addr = self._resolve_pe_import_thunk(r2, name, iat_address, pe_header)
                    if addr != iat_address:
                        xref_addresses.insert(0, addr)
                if name and addr:
                    imported = {
                        "name": name,
                        "address": addr,
                        "type": imp.get("type", "UNKNOWN"),
                        "dll": imp.get("libname", "unknown"),
                    }
                    if binary_type == "pe":
                        imported["xref_addresses"] = xref_addresses
                    imports.append(imported)

        except Exception as e:
            logger.debug(f"Failed to get imports: {e}")

        return imports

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
    def _resolve_pe_import_thunk(r2: Any, name: str, iat_address: int, pe_header: dict[str, Any] | None) -> int:
        image_base = (pe_header or {}).get("image_base")
        iat_addresses = {iat_address}
        if image_base:
            iat_addresses.add(image_base + iat_address)
        if pe_header is not None and not pe_header.get("is_pe32_plus") and image_base:
            functions = {
                function.get("name"): function
                for function in r2.cmdj("aflj") or []
                if function.get("name") and function.get("addr")
            }
            thunk = functions.get(f"sym._{name}")
            if thunk is None:
                return iat_address
            thunk_address = thunk["addr"]
            instructions = r2.cmdj(f"pdj 1 @ 0x{thunk_address:x}") or []
            return thunk_address if APIHashingPass._indirect_jump_target(instructions) in iat_addresses else iat_address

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
    def _build_stub(api_name: str, hash_value: int, plt_address: int, cave_address: int) -> bytes | None:
        jump_offset = plt_address - (cave_address + 10)
        if not _SIGNED_32_MIN <= jump_offset <= _SIGNED_32_MAX:
            logger.debug(f"Stub jump offset out of range for {api_name} (cave 0x{cave_address:x})")
            return None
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
        return list({xref.get("from"): xref for xref in xrefs}.values()), lookup_diagnostics

    @staticmethod
    def _patchable_call_size(call: bytes) -> tuple[int | None, str]:
        for opcode, size in ((b"\xe8", _RELATIVE_CALL_SIZE), (b"\xff\x15", _INDIRECT_IAT_CALL_SIZE)):
            if call.startswith(opcode):
                return (size if len(call) >= size else None), "unreadable_call"
        return None, "unsupported_opcode"

    @staticmethod
    def _patch_call_sites(
        binary: Any, xrefs: list[dict[str, Any]], cave_address: int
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
            patched_call = call_opcode + new_offset.to_bytes(4, "little", signed=True)
            if binary.write_bytes(call_site, patched_call):
                patched_sites.append(
                    {
                        "address": hex(call_site),
                        "original_bytes": original_call[:call_size].hex(),
                        "patched_bytes": patched_call.hex(),
                    }
                )
            else:
                skipped["write_failed"] = skipped.get("write_failed", 0) + 1
        diagnostics: dict[str, Any] = {"xref_count": len(xrefs), **skipped}
        if opcode_prefix_counts:
            diagnostics["unsupported_opcode_prefixes"] = opcode_prefix_counts
        return patched_sites, diagnostics

    def _apply_hashed_import(
        self, binary: Any, imported: dict[str, Any], hash_value: int, caves: list[CodeCave], cave_index: int
    ) -> tuple[bool, int]:
        stub_size = 10
        api_name = imported.get("name", "")
        plt_address = imported.get("address", 0)
        cave_address, cave_index = self._allocate_stub(caves, cave_index, stub_size)
        if cave_address is None:
            logger.warning("Skipping API hashing for %s: no executable code cave is available", api_name)
            return False, cave_index
        stub_bytes = self._build_stub(api_name, hash_value, plt_address, cave_address)
        if stub_bytes is None:
            return False, cave_index
        original_cave = binary.read_bytes(cave_address, stub_size)
        if not original_cave:
            logger.debug(f"Skipping API hashing for {api_name}: cannot read cave bytes at 0x{cave_address:x}")
            return False, cave_index
        if not binary.write_bytes(cave_address, stub_bytes):
            logger.warning("Skipping API hashing for %s: failed to write its resolver stub", api_name)
            return False, cave_index
        xrefs, lookup_diagnostics = self._find_import_xrefs(binary, imported)
        patched_sites, diagnostics = self._patch_call_sites(binary, xrefs, cave_address)
        diagnostics.update(lookup_diagnostics)
        if not patched_sites:
            if not binary.write_bytes(cave_address, original_cave):
                logger.error("Failed to restore unused API hashing stub for %s at 0x%x", api_name, cave_address)
            logger.warning(
                "Skipping API hashing for %s: no patchable call sites were found (%s)", api_name, diagnostics
            )
            return False, cave_index
        self._record_mutation(
            function_address=None,
            start_address=cave_address,
            end_address=cave_address + stub_size,
            original_bytes=original_cave,
            mutated_bytes=stub_bytes,
            original_disasm=f"import {api_name} @ 0x{plt_address:x}",
            mutated_disasm=f"mov eax, 0x{hash_value:08x}; jmp 0x{plt_address:x}",
            mutation_kind="api_hashing",
            metadata={"patched_call_sites": patched_sites},
        )
        logger.debug(f"Hashed {api_name} -> 0x{hash_value:08X} ({len(patched_sites)} call sites patched)")
        return True, cave_index

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply API hashing mutation.

        For each hashable import, writes a small trampoline stub to a code
        cave that stores the hash as an immediate value before jumping to
        the original PLT entry. Call sites are patched to go through the
        trampoline, obscuring direct PLT references in static analysis.
        """
        self._reset_random()
        logger.info("Applying API hashing mutation")

        imports = self._find_imports(binary)
        hashed_count = 0
        skipped_count = 0

        caves = CaveFinder(binary).find_caves()
        cave_idx = 0

        if self._session is not None:
            self._create_mutation_checkpoint("api_hashing")

        for imp in imports:
            api_name = imp.get("name", "")
            plt_addr = imp.get("address", 0)
            if plt_addr == 0:
                continue

            hash_value = self._hash_known_api(api_name)
            if hash_value is None:
                skipped_count += 1
                continue

            applied, cave_idx = self._apply_hashed_import(binary, imp, hash_value, caves, cave_idx)
            if applied:
                hashed_count += 1
            else:
                skipped_count += 1

        return {
            "imports_found": len(imports),
            "imports_hashed": hashed_count,
            "imports_skipped": skipped_count,
            "hash_algorithm": self.hash_algorithm,
            "architecture": self.arch,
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
