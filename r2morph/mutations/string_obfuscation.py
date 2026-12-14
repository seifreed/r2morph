"""
String obfuscation mutation pass.

Encodes unreferenced string data in binary data sections without adding
runtime decode stubs.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, ClassVar, Literal

import r2morph.core.randomness as random
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.platform.pe_handler_parsing import read_pe_header

logger = logging.getLogger(__name__)

_ASCII_UPPER_A = 0x41
_ASCII_UPPER_Z = 0x5A
_ASCII_LOWER_A = 0x61
_ASCII_LOWER_Z = 0x7A
_MAX_STATIC_POINTER_SCAN_STRING_BYTES = 8192
_MAX_STATIC_POINTER_SEARCH_BYTES = 128 * 1024 * 1024
_STATIC_POINTER_SCAN_CHUNK_BYTES = 1024 * 1024
_BITS_THUMB = 16
_BITS_32 = 32
_BITS_64 = 64
_PE_NON_POINTER_METADATA_PREFIXES = (".debug", ".edata", ".idata", ".reloc", ".rsrc", ".pdata", ".xdata")


@dataclass
class _StaticPointerWorkBudget:
    remaining_search_bytes: int


@dataclass(frozen=True)
class _StringReferenceScan:
    instruction_references: frozenset[int] | None
    instruction_scan_required: bool
    static_reference_regions: list[tuple[int, int, int]] | None
    static_pointer_width: int | None
    static_byteorder: Literal["little", "big"] | None
    static_pointer_budget: _StaticPointerWorkBudget
    address_base: int
    static_scan_required: bool


class StringObfuscationPass(MutationPass):
    """
    Mutation pass that obfuscates string literals.

    This pass encodes printable strings in data sections only when no
    references are discovered. It does not generate runtime decode stubs, so
    referenced strings are left unchanged.

    Supported encodings:
    - XOR with single-byte key
    - ROT13 for alphabetic strings
    - Byte swap (endianness flip)

    Config options:
        - probability: Probability of obfuscating found string (default: 0.5)
        - max_strings_per_section: Max strings to obfuscate per section (default: 10)
        - encoding: Encoding type ("xor", "rot13", "swap", "random") (default: "random")
        - min_string_length: Minimum string length to obfuscate (default: 4)
        - preserve_null: Whether to preserve null terminators (default: True)
    """

    ENCODINGS: ClassVar[list[str]] = ["xor", "rot13", "swap"]

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="StringObfuscation", config=config)
        self.probability = self.config.get("probability", 0.5)
        self.max_strings = self.config.get("max_strings_per_section", 10)
        self.encoding = self.config.get("encoding", "random")
        self.min_length = self.config.get("min_string_length", 4)
        self.preserve_null = self.config.get("preserve_null", True)
        self.set_support(
            formats=("ELF", "Mach-O", "PE"),
            architectures=("x86_64", "x86", "arm64", "arm32"),
            validators=("structural",),
            stability="stable",
            notes=(
                "obfuscates string data in sections",
                "only encodes strings with no discovered references",
                "does not generate runtime decode stubs",
            ),
        )

    def _find_strings(self, binary: Any, section: dict[str, Any], *, reference_base: int = 0) -> list[dict[str, Any]]:
        """
        Find printable string candidates in a section.

        Args:
            binary: Any instance
            section: Section dictionary from r2

        Returns:
            List of string dictionaries with addr, size, and content
        """
        strings: list[dict[str, Any]] = []
        addr = section.get("vaddr", section.get("addr", 0))
        size = section.get("size", section.get("vsize", 0))

        if size == 0:
            return strings

        try:
            data = binary.read_bytes(addr, size)
        except Exception:
            return strings

        if not data:
            return strings

        current_start = 0
        current_string = bytearray()

        printable_range = range(0x20, 0x7F)

        for i, byte in enumerate(data):
            if byte in printable_range:
                current_string.append(byte)
            elif byte == 0 and current_string:
                if len(current_string) >= self.min_length:
                    strings.append(
                        {
                            "addr": addr + current_start,
                            "reference_addr": self._normalize_reference_address(addr + current_start, reference_base),
                            "size": len(current_string),
                            "content": bytes(current_string).decode("ascii", errors="ignore"),
                            "offset_in_section": current_start,
                        }
                    )
                current_string = bytearray()
                current_start = i + 1
            else:
                current_string = bytearray()
                current_start = i + 1

        return strings

    def _xor_encode(self, data: bytes, key: int) -> bytes:
        """XOR encode data with a single-byte key."""
        return bytes(b ^ key for b in data)

    def _rot13_encode(self, data: bytes) -> bytes:
        """Apply ROT13 encoding to alphabetic characters."""
        result = bytearray()
        for b in data:
            if _ASCII_UPPER_A <= b <= _ASCII_UPPER_Z:
                result.append(((b - _ASCII_UPPER_A + 13) % 26) + _ASCII_UPPER_A)
            elif _ASCII_LOWER_A <= b <= _ASCII_LOWER_Z:
                result.append(((b - _ASCII_LOWER_A + 13) % 26) + _ASCII_LOWER_A)
            else:
                result.append(b)
        return bytes(result)

    @staticmethod
    def _normalize_reference_address(address: int, image_base: int) -> int:
        """Accept either an RVA or an already absolute PE virtual address."""
        return address + image_base if address < image_base else address

    def _swap_encode(self, data: bytes) -> bytes:
        """Swap byte pairs (simple encoding)."""
        result = bytearray(len(data))
        for i in range(0, len(data) - 1, 2):
            result[i] = data[i + 1]
            result[i + 1] = data[i]
        if len(data) % 2:
            result[-1] = data[-1]
        return bytes(result)

    def _encode_string(self, data: bytes, encoding: str) -> tuple[bytes, int]:
        """
        Encode string data with specified encoding.

        Args:
            data: Original string bytes
            encoding: Encoding type ("xor", "rot13", "swap")

        Returns:
            Tuple of (encoded_data, key)
        """
        key = 0

        if encoding == "xor":
            key = random.randint(0x01, 0xFF)
            return self._xor_encode(data, key), key
        elif encoding == "rot13":
            return self._rot13_encode(data), 0
        elif encoding == "swap":
            return self._swap_encode(data), 0
        else:
            return data, 0

    @staticmethod
    def _instruction_reference_values(binary: Any, address_base: int = 0) -> frozenset[int] | None:
        """Collect conservative instruction operands that may reference data."""
        try:
            functions = binary.get_functions()
            if not functions:
                return None

            references: set[int] = set()
            analyzed_functions = 0
            for function in functions:
                address = function.get("addr", function.get("offset"))
                if not isinstance(address, int):
                    return None
                instructions = binary.get_function_disasm(address)
                if not instructions:
                    return None
                analyzed_functions += 1
                for instruction in instructions:
                    for field in ("ptr", "val"):
                        value = instruction.get(field)
                        if isinstance(value, int):
                            references.add(value)
            if analyzed_functions != len(functions):
                return None

            return StringObfuscationPass._map_file_offset_references(
                references, binary.get_sections(), address_base=address_base
            )
        except Exception as error:
            logger.warning("Cannot scan instruction references conservatively: %s", error)
            return None

    @staticmethod
    def _is_macho_relocatable_object_without_functions(binary: Any, binary_format: str) -> bool:
        """Allow relocation-backed xref analysis for Mach-O objects with no decoded functions."""
        if not binary_format.startswith("mach"):
            return False
        try:
            r2 = getattr(binary, "r2", None)
            command = getattr(r2, "cmdj", None)
            info = command("ij") if callable(command) else None
            core = info.get("core", {}) if isinstance(info, dict) else {}
            binary_info = info.get("bin", {}) if isinstance(info, dict) else {}
        except Exception as error:
            logger.warning("Cannot verify Mach-O object type for string reference scan: %s", error)
            return False
        if not isinstance(core, dict) or not isinstance(binary_info, dict):
            return False
        return core.get("type") == "Relocatable object" and binary_info.get("bintype") == "mach0"

    @staticmethod
    def _map_file_offset_references(
        references: set[int], sections: list[dict[str, Any]], *, address_base: int = 0
    ) -> frozenset[int] | None:
        """Map file-offset operands to section virtual addresses, failing closed on incomplete metadata."""
        if not sections:
            return None

        mapped_references = set(references)
        for section in sections:
            file_offset = section.get("paddr")
            virtual_address = section.get("vaddr", section.get("addr"))
            size = section.get("size", section.get("vsize"))
            if not isinstance(size, int):
                return None
            if size <= 0:
                continue
            if not isinstance(file_offset, int) or not isinstance(virtual_address, int):
                return None
            absolute_address = StringObfuscationPass._normalize_reference_address(virtual_address, address_base)
            mapped_references.update(
                absolute_address + value - file_offset
                for value in references
                if file_offset <= value < file_offset + size
            )
        return frozenset(mapped_references)

    @staticmethod
    def _has_no_xrefs(binary: Any, address: int, size: int) -> bool:
        """Return true only when every byte in a candidate range has a complete empty xref result."""
        try:
            for byte_address in range(address, address + size):
                references = binary.get_xrefs_to(byte_address)
                if references is None:
                    logger.warning("Cannot prove string at 0x%x is unreferenced: xref lookup unavailable", address)
                    return False
                if references:
                    logger.info("Skipping referenced string at 0x%x", address)
                    return False
        except Exception as error:
            logger.warning("Cannot prove string at 0x%x is unreferenced: %s", address, error)
            return False
        return True

    @staticmethod
    def _is_unreferenced(
        binary: Any,
        address: int,
        size: int,
        *,
        reference_scan: _StringReferenceScan | None = None,
        static_reference_targets: tuple[int, ...] = (),
    ) -> bool:
        if not StringObfuscationPass._has_no_xrefs(binary, address, size):
            return False

        if reference_scan is not None and reference_scan.instruction_scan_required:
            if reference_scan.instruction_references is None:
                logger.warning("Cannot prove string at 0x%x is unreferenced: instruction scan unavailable", address)
                return False
            if any(address <= reference < address + size for reference in reference_scan.instruction_references):
                logger.info("Skipping string with an instruction reference at 0x%x", address)
                return False

        if reference_scan is not None and reference_scan.static_scan_required:
            if (
                reference_scan.static_reference_regions is None
                or reference_scan.static_pointer_width not in (4, 8)
                or reference_scan.static_byteorder not in ("little", "big")
            ):
                logger.warning("Cannot prove string at 0x%x is unreferenced: static pointer scan unavailable", address)
                return False
            static_reference = StringObfuscationPass._has_static_pointer_reference(
                binary,
                reference_scan,
                static_reference_targets,
                size,
            )
            if static_reference is not False:
                logger.info("Skipping string with a static data pointer at 0x%x", address)
                return False
        return True

    @staticmethod
    def _map_static_reference_regions(
        sections: list[dict[str, Any]],
        *,
        binary_format: str = "",
    ) -> list[tuple[int, int, int]] | None:
        """Validate file and virtual mappings without loading section contents."""
        if not sections:
            return None

        regions: list[tuple[int, int, int]] = []
        for section in sections:
            section_name = str(section.get("name", "")).casefold()
            if binary_format.casefold().startswith("pe") and section_name.startswith(_PE_NON_POINTER_METADATA_PREFIXES):
                # PE directory, unwind, relocation, and debug sections store structured metadata,
                # not process pointers to application strings. Raw scanning creates false references.
                continue
            size = section.get("size", section.get("vsize"))
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                return None
            if size == 0:
                continue

            file_offset = section.get("paddr")
            virtual_address = section.get("vaddr", section.get("addr"))
            if (
                isinstance(file_offset, bool)
                or not isinstance(file_offset, int)
                or file_offset < 0
                or isinstance(virtual_address, bool)
                or not isinstance(virtual_address, int)
                or virtual_address < 0
            ):
                return None
            regions.append((file_offset, virtual_address, size))
        return regions

    @classmethod
    def _prepare_reference_scan(
        cls, binary: Any, sections: list[dict[str, Any]]
    ) -> tuple[_StringReferenceScan | None, str | None]:
        """Prepare conservative instruction, static-data, and xref scans."""
        get_arch_info = getattr(binary, "get_arch_info", None)
        if not callable(get_arch_info):
            return None, None

        architecture = get_arch_info()
        binary_format = str(architecture.get("format", "")).lower()
        try:
            functions = binary.get_functions()
        except Exception:
            functions = None
        instruction_scan_required = not (
            isinstance(functions, list)
            and not functions
            and cls._is_macho_relocatable_object_without_functions(binary, binary_format)
        )

        bits = architecture.get("bits")
        if bits == _BITS_64:
            pointer_width = 8
        elif bits in (_BITS_THUMB, _BITS_32):
            # Thumb reports 16-bit instructions; the architecture uses 32-bit pointers.
            pointer_width = 4
        else:
            pointer_width = None

        endian = str(architecture.get("endian", "")).lower()
        byteorder: Literal["little", "big"] | None = None
        if endian == "little":
            byteorder = "little"
        elif endian == "big":
            byteorder = "big"
        address_base = 0
        if binary_format.startswith("pe"):
            binary_path = getattr(binary, "path", None)
            header = read_pe_header(binary_path) if binary_path is not None else None
            image_base = header.get("image_base") if isinstance(header, dict) else None
            if not isinstance(image_base, int) or image_base <= 0:
                logger.warning("Cannot safely obfuscate PE strings without a valid image base")
                return None, "PE image base unavailable"
            address_base = image_base

        instruction_references = (
            cls._instruction_reference_values(binary, address_base) if instruction_scan_required else None
        )
        reference_regions = cls._map_static_reference_regions(sections, binary_format=binary_format)
        return (
            _StringReferenceScan(
                instruction_references=instruction_references,
                instruction_scan_required=instruction_scan_required,
                static_reference_regions=reference_regions,
                static_pointer_width=pointer_width,
                static_byteorder=byteorder,
                static_pointer_budget=_StaticPointerWorkBudget(_MAX_STATIC_POINTER_SEARCH_BYTES),
                address_base=address_base,
                static_scan_required=True,
            ),
            None,
        )

    @staticmethod
    def _build_static_pointer_patterns(
        reference_scan: _StringReferenceScan,
        target_bases: tuple[int, ...],
        target_size: int,
    ) -> set[bytes] | None:
        """Build all encodings of pointers into a candidate range."""
        if target_size > _MAX_STATIC_POINTER_SCAN_STRING_BYTES:
            logger.info("Skipping oversized string range during static pointer scan")
            return None
        pointer_width = reference_scan.static_pointer_width
        byteorder = reference_scan.static_byteorder
        if pointer_width not in (4, 8) or byteorder not in ("little", "big"):
            return None

        valid_bases = {base for base in target_bases if base >= 0}
        max_pointer = (1 << (pointer_width * 8)) - 1
        patterns: set[bytes] = set()
        for base in valid_bases:
            for displacement in range(target_size):
                target = base + displacement
                if target <= max_pointer:
                    patterns.add(target.to_bytes(pointer_width, byteorder, signed=False))
        return patterns

    @staticmethod
    def _search_static_pointer_patterns(
        binary: Any,
        regions: list[tuple[int, int, int]],
        patterns: set[bytes],
        pointer_width: int,
    ) -> bool | None:
        """Search sections in bounded chunks, returning None when any read is incomplete."""
        for _file_offset, virtual_address, size in regions:
            offset = 0
            overlap = b""
            while offset < size:
                chunk_size = min(_STATIC_POINTER_SCAN_CHUNK_BYTES, size - offset)
                try:
                    data = binary.read_bytes(virtual_address + offset, chunk_size)
                except Exception as error:
                    logger.warning(
                        "Cannot scan section at 0x%x for string pointers: %s", virtual_address + offset, error
                    )
                    return None
                if not isinstance(data, (bytes, bytearray)) or len(data) != chunk_size:
                    logger.warning(
                        "Cannot scan section at 0x%x for string pointers: incomplete read", virtual_address + offset
                    )
                    return None
                section_data = overlap + bytes(data)
                if any(section_data.find(pattern) >= 0 for pattern in patterns):
                    return True
                overlap = section_data[-(pointer_width - 1) :] if pointer_width > 1 else b""
                offset += chunk_size
        return False

    @staticmethod
    def _has_static_pointer_reference(
        binary: Any,
        reference_scan: _StringReferenceScan,
        target_bases: tuple[int, ...],
        target_size: int,
    ) -> bool | None:
        """Search mapped sections within one shared work budget; None means fail closed."""
        regions = reference_scan.static_reference_regions
        pointer_width = reference_scan.static_pointer_width
        patterns = StringObfuscationPass._build_static_pointer_patterns(reference_scan, target_bases, target_size)
        if regions is None or patterns is None or pointer_width not in (4, 8):
            return None
        if not patterns:
            return False
        section_bytes = sum(
            size + max(0, (size - 1) // _STATIC_POINTER_SCAN_CHUNK_BYTES) * (pointer_width - 1)
            for _file_offset, _virtual_address, size in regions
        )
        estimated_search_bytes = section_bytes * len(patterns)
        budget = reference_scan.static_pointer_budget
        if estimated_search_bytes > budget.remaining_search_bytes:
            logger.info("Skipping string: static pointer scan work budget exhausted")
            return None
        budget.remaining_search_bytes -= estimated_search_bytes
        return StringObfuscationPass._search_static_pointer_patterns(binary, regions, patterns, pointer_width)

    @staticmethod
    def _select_data_sections(sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Select data sections across ELF, PE, and radare2's Mach-O names."""
        data_sections = []
        for section in sections:
            section_name = str(section.get("name", "")).lower()
            is_named_data = section_name in (
                ".data",
                ".rodata",
                ".rdata",
                "__data",
                "__const",
                "__cstring",
            ) or section_name.startswith(".rodata.")
            is_segmented_macho_data = section_name.endswith((".__data", ".__const", ".__cstring"))
            if is_named_data or is_segmented_macho_data:
                data_sections.append(section)
        if data_sections:
            return data_sections

        # radare2 reports section ``perm`` as a string (e.g. "-rw-").
        return [section for section in sections if "w" in str(section.get("perm", ""))]

    def _obfuscate_string(self, binary: Any, section: dict[str, Any], string_info: dict[str, Any]) -> int:
        """Encode one unreferenced string and return its byte count when applied."""
        bytes_encoded = 0
        if random.chance(self.probability):
            address = string_info.get("addr")
            size = string_info.get("size")
            if isinstance(address, int) and isinstance(size, int) and size > 0:
                mutation_checkpoint = self._create_mutation_checkpoint("string_obfuscate")
                try:
                    encoding = self.encoding
                    if encoding == "random":
                        encoding = random.choice(self.ENCODINGS)

                    original_bytes = binary.read_bytes(address, size)
                    if len(original_bytes) == size:
                        baseline = {}
                        if self._validation_manager is not None:
                            baseline = self._validation_manager.capture_structural_baseline(binary, None)

                        encoded_bytes_value, _key = self._encode_string(original_bytes, encoding)
                        if self._write_bytes_transactionally(binary, address, original_bytes, encoded_bytes_value):
                            record = self._record_mutation(
                                function_address=None,
                                start_address=address,
                                end_address=address + size - 1,
                                # String bytes and XOR keys can reveal the source text in reports.
                                original_bytes=b"",
                                mutated_bytes=b"",
                                original_disasm=f"string_data({size} bytes)",
                                mutated_disasm=f"{encoding}_encoded",
                                mutation_kind="string_obfuscation",
                                metadata={
                                    "encoding": encoding,
                                    "string_length": size,
                                    "content_redacted": True,
                                    "section": section.get("name", "unknown"),
                                    "structural_baseline": baseline,
                                },
                            )
                            if self._validate_string_record(
                                binary, record, mutation_checkpoint, address, original_bytes
                            ):
                                logger.info(
                                    "Obfuscated string at 0x%x (%s, len=%d)",
                                    address,
                                    encoding,
                                    size,
                                )
                                bytes_encoded = size
                except MutationRollbackError:
                    raise
                except Exception as error:
                    logger.debug("Failed to obfuscate string at 0x%x: %s", address, error)
        return bytes_encoded

    def _validate_string_record(
        self,
        binary: Any,
        record: Any,
        mutation_checkpoint: Any,
        address: int,
        original_bytes: bytes,
    ) -> bool:
        """Validate the mutation, rolling it back even when no session exists."""
        if self._validation_manager is None:
            return True
        try:
            outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
        except Exception as error:
            logger.warning("String validation failed at 0x%x: %s", address, error)
            if mutation_checkpoint is not None:
                self._rollback_mutation(binary, mutation_checkpoint)
            else:
                self._restore_string_bytes(binary, address, original_bytes)
                self._records.pop()
            return False
        if outcome.passed:
            return True
        if mutation_checkpoint is not None:
            self._rollback_mutation(binary, mutation_checkpoint)
        else:
            self._restore_string_bytes(binary, address, original_bytes)
            self._records.pop()
        return False

    @staticmethod
    def _restore_string_bytes(binary: Any, address: int, original_bytes: bytes) -> None:
        """Restore original bytes and verify them, failing fatally if uncertain."""
        try:
            binary.write_bytes(address, original_bytes)
            restored = binary.read_bytes(address, len(original_bytes))
        except Exception as error:
            raise MutationRollbackError(
                f"String obfuscation rollback could not verify bytes at 0x{address:x}"
            ) from error
        if restored != original_bytes:
            raise MutationRollbackError(f"String obfuscation rollback could not verify bytes at 0x{address:x}")

    @classmethod
    def _write_bytes_transactionally(cls, binary: Any, address: int, original_bytes: bytes, replacement: bytes) -> bool:
        """Write replacement bytes, verify them, and restore on any uncertainty."""
        try:
            current = binary.read_bytes(address, len(original_bytes))
        except Exception:
            return False
        if current != original_bytes or len(replacement) != len(original_bytes):
            return False

        write_succeeded = False
        try:
            write_succeeded = bool(binary.write_bytes(address, replacement))
        except Exception as error:
            logger.debug("String write failed at 0x%x: %s", address, error)
        if write_succeeded:
            try:
                if binary.read_bytes(address, len(replacement)) == replacement:
                    return True
            except Exception as error:
                logger.debug("String write verification failed at 0x%x: %s", address, error)

        cls._restore_string_bytes(binary, address, original_bytes)
        return False

    def _process_section(
        self,
        binary: Any,
        section: dict[str, Any],
        *,
        reference_scan: _StringReferenceScan | None = None,
    ) -> tuple[bool, int, int]:
        """Process one data section and return candidate, mutation, and byte counts."""
        section_file_offset = section.get("paddr")
        if isinstance(section_file_offset, bool) or not isinstance(section_file_offset, int):
            section_file_offset = -1
        strings = [
            string
            for string in self._find_strings(
                binary,
                section,
                reference_base=reference_scan.address_base if reference_scan is not None else 0,
            )
            if self._is_unreferenced(
                binary,
                string.get("reference_addr", string["addr"]),
                string["size"],
                reference_scan=reference_scan,
                static_reference_targets=(
                    string["reference_addr"],
                    string["addr"],
                    section_file_offset + string["offset_in_section"],
                    string["reference_addr"] - (reference_scan.address_base if reference_scan is not None else 0),
                ),
            )
        ]
        if not strings:
            return False, 0, 0

        selected = random.sample(strings, min(self.max_strings, len(strings)))
        encoded_sizes = [self._obfuscate_string(binary, section, string) for string in selected]
        applied_sizes = [size for size in encoded_sizes if size > 0]
        return True, len(applied_sizes), sum(applied_sizes)

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply string obfuscation to the binary.

        Args:
            binary: Any instance to mutate

        Returns:
            Dictionary with mutation statistics
        """
        self._reset_random()

        self._ensure_analyzed(binary)

        sections = binary.get_sections()
        if not sections:
            logger.warning("No sections found in binary")
            return {"mutations_applied": 0, "skipped": True, "reason": "no sections"}

        reference_scan, skip_reason = self._prepare_reference_scan(binary, sections)
        if skip_reason is not None:
            return {"mutations_applied": 0, "skipped": True, "reason": skip_reason}

        data_sections = self._select_data_sections(sections)

        strings_obfuscated = 0
        bytes_encoded = 0
        sections_processed = 0

        logger.info(f"String obfuscation: processing {len(data_sections)} data sections")

        for section in data_sections:
            has_candidates, mutation_count, encoded_size = self._process_section(
                binary,
                section,
                reference_scan=reference_scan,
            )
            if not has_candidates:
                continue
            sections_processed += 1
            strings_obfuscated += mutation_count
            bytes_encoded += encoded_size

        logger.info(
            f"String obfuscation complete: {strings_obfuscated} strings, "
            f"{bytes_encoded} bytes in {sections_processed} sections"
        )

        return {
            "mutations_applied": strings_obfuscated,
            "strings_obfuscated": strings_obfuscated,
            "bytes_encoded": bytes_encoded,
            "sections_processed": sections_processed,
            "encoding_types": list(self.ENCODINGS),
            "total_data_sections": len(data_sections),
        }
