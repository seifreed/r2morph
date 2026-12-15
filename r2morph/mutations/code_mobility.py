"""
Code Mobility - Move code between sections.

Distributes code blocks across different sections of the binary,
breaking spatial locality and making analysis harder by
scattering related code across non-contiguous regions.

Example transformation:

    Original (.text):
        func_A:
            mov eax, 1
            add eax, 2
            ret
        func_B:
            mov ebx, 3
            ret

    Mobilized:
        .text:
            jmp func_B_impl    ; func_A jumps to implementation

        .mobile_0:
        func_A_impl:
            mov eax, 1
            jmp func_A_cont

        .mobile_1:
        func_A_cont:
            add eax, 2
            ret

        .mobile_2:
        func_B_impl:
            mov ebx, 3
            ret

Benefits:
    - Breaks spatial locality assumptions in analysis
    - Makes function boundary detection harder
    - Distributes code entropy across sections
    - Complicates linear disassembly

Implementation uses CaveFinder to locate executable code caves,
relocates blocks with trampoline jumps at original sites, and
appends return jumps at the end of each relocated block.
"""

from __future__ import annotations

import logging
import struct
from pathlib import Path
from typing import Any

import r2morph.core.randomness as random
from r2morph.analysis.exception_reader import ExceptionInfoReader
from r2morph.core.constants import ARCH_BITS_64, MINIMUM_FUNCTION_SIZE
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.code_mobility_helpers import (
    can_move_block,
    interleave_blocks,
    select_target_section,
)
from r2morph.mutations.code_mobility_models import (
    MobileBlock,
    MobilityPlan,
    calculate_section_offsets,
    estimate_size_with_jumps,
)
from r2morph.mutations.relocation_safety import instructions_are_relocatable
from r2morph.platform.pe_handler import LIEF_AVAILABLE, PEHandler
from r2morph.platform.pe_handler_parsing import read_pe_header
from r2morph.relocations.cave_finder import CaveFinder, CodeCave

logger = logging.getLogger(__name__)

_RELATIVE_JUMP_SIZE_BYTES = 5
_MAX_X86_64_XREF_SCAN_SIZE = 4096
_SIGNED_32_MIN = -(1 << 31)
_SIGNED_32_MAX = (1 << 31) - 1
_PE_ARM64_MACHINE = 0xAA64
_PE_ARMNT_MACHINE = 0x01C4
_ARM64_BITS = 64
_ARM32_BITS = 32
_ARMNT_BITS = 16
_PE32_MAGIC = 0x10B
_PE_DLL_CHARACTERISTIC = 0x2000
_ARM64_INSTRUCTION_SIZE_BYTES = 4
_ARM64_BRANCH_IMMEDIATE_MIN = -(1 << 25)
_ARM64_BRANCH_IMMEDIATE_MAX = (1 << 25) - 1
_ARM64_NOP = bytes.fromhex("1f2003d5")
_ARM64_MAX_BLOCK_SIZE_BYTES = 256
_ARM64_RELOCATABLE_MNEMONICS = frozenset(
    {
        "add",
        "adds",
        "and",
        "asr",
        "cmp",
        "cmn",
        "eor",
        "lsl",
        "lsr",
        "mov",
        "movk",
        "movz",
        "mvn",
        "nop",
        "orr",
        "ret",
        "sub",
        "subs",
        "tst",
    }
)
_ARM32_INSTRUCTION_SIZE_BYTES = 4
_ARM32_BRANCH_IMMEDIATE_MIN = -(1 << 23)
_ARM32_BRANCH_IMMEDIATE_MAX = (1 << 23) - 1
_ARM32_NOP = bytes.fromhex("00f020e3")
_ARM32_MAX_BLOCK_SIZE_BYTES = 256
_ARM32_RELOCATABLE_MNEMONICS = frozenset(
    {
        "add",
        "adds",
        "and",
        "ands",
        "asr",
        "bics",
        "cmp",
        "cmn",
        "eor",
        "lsl",
        "lsr",
        "mov",
        "movs",
        "mvn",
        "nop",
        "orr",
        "ror",
        "rsb",
        "rsbs",
        "sub",
        "subs",
        "tst",
    }
)
_THUMB_INSTRUCTION_SIZE_BYTES = 2
_THUMB_BRANCH_IMMEDIATE_MIN = -(1 << 10)
_THUMB_BRANCH_IMMEDIATE_MAX = (1 << 10) - 1
_THUMB_NOP = bytes.fromhex("00bf")
_THUMB_MAX_BLOCK_SIZE_BYTES = 128
_THUMB_RELOCATABLE_MNEMONICS = frozenset(
    {"adds", "ands", "asrs", "cmp", "cmn", "eors", "lsls", "lsrs", "mov", "movs", "orrs", "subs", "tst"}
)
_UNWIND_SECTION_NAMES = frozenset(
    {
        ".ARM.exidx",
        ".ARM.extab",
        ".eh_frame",
        ".gcc_except_table",
        ".pdata",
        ".xdata",
        ".eh_frame_hdr",
        "__unwind_info",
    }
)
_UNWIND_SECTION_NAMES_LOWER = frozenset(name.lower() for name in _UNWIND_SECTION_NAMES)
_ELF64_HEADER_SIZE = 64
_ELF64_PROGRAM_HEADER_SIZE = 56
_ELF64_SECTION_HEADER_SIZE = 64
_ELF64_MAX_PROGRAM_HEADERS = 128
_ELF64_MAX_SECTION_HEADERS = 8192
_ELF_AARCH64_MACHINE = 183
_ELF32_HEADER_SIZE = 52
_ELF32_PROGRAM_HEADER_SIZE = 32
_ELF32_SECTION_HEADER_SIZE = 40
_ELF32_MAX_PROGRAM_HEADERS = 128
_ELF32_MAX_SECTION_HEADERS = 8192
_ELF_ARM_MACHINE = 40
_ELF_ET_EXEC = 2
_ELF_PT_LOAD = 1
_ELF_FORBIDDEN_PROGRAM_TYPES = frozenset({2, 3, 0x6474E550, 0x70000001})
_ELF_FORBIDDEN_SECTION_TYPES = frozenset({4, 6, 9, 11, 19})
_ELF_SHT_SYMTAB = 2
_ELF_SHT_STRTAB = 3
_ELF_SHT_NOBITS = 8
_ELF_SHT_PROGBITS = 1
_ELF_SHF_ALLOC = 0x2
_ELF_SHF_EXECINSTR = 0x4
_ELF_PF_X = 0x1
_ELF_PAGE_SIZE = 0x1000


def _read_unwind_frames(binary: Any) -> tuple[dict[int, Any] | None, str | None]:
    """Read exception metadata before relocating code blocks."""
    if not hasattr(binary, "get_arch_info"):
        return {}, None
    try:
        sections = binary.get_sections()
        has_unwind_section = any(
            str(section.get("name", "")).rstrip("\x00") in _UNWIND_SECTION_NAMES
            for section in sections
            if isinstance(section, dict)
        )
        if not has_unwind_section:
            return {}, None
        reader = ExceptionInfoReader(binary)
        frames = reader.read_exception_frames()
        return frames, reader.read_error
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError) as exc:
        logger.debug("Failed to read unwind metadata before code mobility: %s", exc)
        return None, "failed to read unwind metadata"


def _function_overlaps_exception_frame(function: dict[str, Any], frames: dict[int, Any]) -> bool:
    """Return whether a function with exception metadata would be relocated."""
    address = function.get("addr")
    size = function.get("size")
    if not isinstance(address, int):
        return False
    function_end = address + max(size, 1) if isinstance(size, int) else address + 1
    return any(
        (frame.lsda_address is not None or frame.landing_pads)
        and frame.function_start < function_end
        and address < frame.function_end
        for frame in frames.values()
    )


def _elf_symbol_ranges_if_safe(
    raw: bytes,
    sections: list[dict[str, int]],
    text_start: int,
    text_end: int,
    *,
    bits: int,
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]] | None:
    """Return (all symbol ranges, strong symbol ranges), or reject malformed tables."""
    entry_size = 16 if bits == _ARM32_BITS else 24
    symbol_format = "<IIIBBH" if bits == _ARM32_BITS else "<IBBHQQ"
    ranges: list[tuple[int, int]] = []
    strong_ranges: list[tuple[int, int]] = []
    try:
        for section in sections:
            if section["type"] != _ELF_SHT_SYMTAB:
                continue
            link = section["link"]
            if (
                link >= len(sections)
                or sections[link]["type"] != _ELF_SHT_STRTAB
                or section.get("entsize") != entry_size
                or section["size"] % entry_size
            ):
                return None
            strings = sections[link]
            string_data = raw[strings["offset"] : strings["offset"] + strings["size"]]
            symbol_data = raw[section["offset"] : section["offset"] + section["size"]]
            for offset in range(0, len(symbol_data), entry_size):
                values = struct.unpack_from(symbol_format, symbol_data, offset)
                if bits == _ARM32_BITS:
                    name_offset, value, size, _info, _other, section_index = values
                else:
                    name_offset, _info, _other, section_index, value, size = values
                name_end = string_data.find(b"\0", name_offset)
                if name_offset >= len(string_data) or name_end < 0:
                    return None
                symbol_name = string_data[name_offset:name_end]
                if section_index == 0:
                    continue
                if value > (1 << bits) - 1 or size > (1 << bits) - value:
                    return None
                symbol_end = value + max(size, 1)
                if value < text_end and text_start < symbol_end:
                    symbol_range = (max(value, text_start), min(symbol_end, text_end))
                    ranges.append(symbol_range)
                    if symbol_name not in {b"$d"} and not symbol_name.startswith(b"$d."):
                        strong_ranges.append(symbol_range)
    except (IndexError, OverflowError, struct.error, TypeError, ValueError):
        return None
    return ranges, strong_ranges


def _function_ranges_if_safe(  # noqa: PLR0911, PLR0912, PLR0913, PLR0917, RUF100
    binary: Any,
    functions: Any,
    text_start: int,
    text_end: int,
    instruction_size: int,
    strong_reserved_ranges: list[tuple[int, int]],
    max_data_function_size: int,
) -> list[tuple[int, int]] | None:
    """Return analyzed function ranges that overlap text, or fail closed on incomplete metadata."""
    if not isinstance(functions, list) or not isinstance(strong_reserved_ranges, list):
        return None
    ranges: list[tuple[int, int]] = []
    text_data: bytes | None = None
    for function in functions:
        if not isinstance(function, dict):
            return None
        address, size = function.get("addr"), function.get("size")
        if type(address) is not int or type(size) is not int or size < 0:
            return None
        if address < text_end and text_start < address + max(size, instruction_size):
            if address % instruction_size:
                return None
            end = min(address + max(size, instruction_size), text_end)
            function_range = (max(address, text_start), end)
            name = function.get("name")
            anonymous_zero_data = (
                isinstance(name, str)
                and name.startswith("fcn.")
                and size > 0
                and size <= max_data_function_size
                and size % instruction_size == 0
                and address >= text_start
                and end <= text_end
                and not any(
                    function_range[0] < reserved_end and reserved_start < function_range[1]
                    for reserved_start, reserved_end in strong_reserved_ranges
                )
            )
            if anonymous_zero_data:
                if text_data is None:
                    try:
                        text_data = binary.read_bytes(text_start, text_end - text_start)
                    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                        return None
                    if len(text_data) != text_end - text_start:
                        return None
                offset = address - text_start
                zero_run_start = offset
                zero_run_end = offset + size
                while zero_run_start >= instruction_size and text_data[
                    zero_run_start - instruction_size : zero_run_start
                ] == bytes(instruction_size):
                    zero_run_start -= instruction_size
                while zero_run_end + instruction_size <= len(text_data) and text_data[
                    zero_run_end : zero_run_end + instruction_size
                ] == bytes(instruction_size):
                    zero_run_end += instruction_size
                zero_run_matches_function = zero_run_start == offset and zero_run_end == offset + size
                if not zero_run_matches_function:
                    ranges.append(function_range)
                    continue
                data = b""
                try:
                    data = binary.read_bytes(address, size)
                    xrefs_are_clear = all(
                        isinstance(xrefs, list) and not xrefs
                        for location in range(address, address + size, instruction_size)
                        for xrefs in [binary.r2.cmdj(f"axtj @ 0x{location:x}")]
                    )
                except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                    xrefs_are_clear = False
                if data == bytes(size) and xrefs_are_clear:
                    continue
            ranges.append(function_range)
    return ranges


def _relocation_bytes(block: MobileBlock, cave_addr: int) -> tuple[bytes, bytes, bytes] | None:
    return_target = block.original_address + block.size
    return_offset = return_target - (cave_addr + block.size + _RELATIVE_JUMP_SIZE_BYTES)
    trampoline_offset = cave_addr - (block.original_address + _RELATIVE_JUMP_SIZE_BYTES)
    if not all(_SIGNED_32_MIN <= offset <= _SIGNED_32_MAX for offset in (return_offset, trampoline_offset)):
        logger.debug(f"Relative jump out of range for block at 0x{block.original_address:x}")
        return None
    return (
        b"\xe9" + return_offset.to_bytes(4, "little", signed=True),
        b"\xe9" + trampoline_offset.to_bytes(4, "little", signed=True),
        b"\x90" * (block.size - _RELATIVE_JUMP_SIZE_BYTES),
    )


class CodeMobilityPass(MutationPass):
    """
    Mutation pass that moves code blocks between sections.

    Distributes code across multiple sections to break spatial
    locality and complicate analysis.

    Config options:
        - probability: Probability of moving each block (default: 0.3)
        - max_blocks: Maximum blocks to move (default: 50)
        - num_sections: Number of mobile sections to create (default: 4)
        - section_prefix: Prefix for mobile section names (default: ".mobile")
        - preserve_order: Whether to preserve original order hints (default: False)
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="CodeMobility", config=config)
        self.probability = self.config.get("probability", 0.3)
        self.max_blocks = self.config.get("max_blocks", 50)
        self.num_sections = self.config.get("num_sections", 4)
        self.section_prefix = self.config.get("section_prefix", ".mobile")
        self.preserve_order = self.config.get("preserve_order", False)
        self.set_support(
            formats=("ELF", "Mach-O", "PE"),
            architectures=("x86_64", "x86", "arm64", "arm"),
            validators=("structural",),
            stability="stable",
            target_cells=(
                ("ELF", "arm"),
                ("ELF", "arm64"),
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("PE", "arm64"),
                ("PE", "arm"),
                ("Mach-O", "x86"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "arm64"),
                ("Mach-O", "arm"),
            ),
            notes=(
                "moves code blocks to different sections",
                "creates mobile sections at end of binary",
                "updates jumps between blocks",
                "Mach-O i386 evidence is limited to object-level emulation.",
                "PE ARM64 is limited to relocation-free images and terminal register-only blocks moved within .text.",
                "ELF AArch64 is limited to static ET_EXEC images with one bounded .text PT_LOAD and terminal "
                "register-only blocks moved within .text.",
                "ELF ARM is limited to static ET_EXEC A32 images with one bounded .text PT_LOAD and terminal "
                "register-only blocks moved within .text.",
                "PE ARMNT Thumb evidence is limited to relocation-free images and 16-bit "
                "register-only return blocks moved into .text NOP caves.",
                "Mach-O ARM64 is limited to relocatable objects and terminal register-only blocks moved within __text.",
                "Mach-O ARM is limited to A32 relocatable objects and terminal register-only blocks moved within "
                "__text.",
            ),
        )

    def _get_basic_blocks(self, binary: Any, func_addr: int) -> list[dict[str, Any]]:
        """Get basic blocks for a function."""
        try:
            return list(binary.get_basic_blocks(func_addr))
        except Exception as e:
            logger.debug(f"Failed to get blocks: {e}")
            return []

    def _can_move_block(self, block: dict[str, Any]) -> tuple[bool, str]:
        return can_move_block(block)

    def _select_target_section(self, block_id: int, num_sections: int) -> str:
        return select_target_section(block_id, num_sections, self.section_prefix)

    def _create_mobility_plan(
        self,
        binary: Any,
        functions: list[dict[str, Any]],
        exception_frames: dict[int, Any] | None = None,
    ) -> MobilityPlan:
        """Create plan for moving blocks."""
        plan = MobilityPlan()
        block_id = 0

        for func in functions:
            func_addr = func.get("addr", 0)

            if exception_frames and _function_overlaps_exception_frame(func, exception_frames):
                logger.debug("Skipping function at 0x%x because it has exception metadata", func_addr)
                continue

            if func.get("size", 0) < MINIMUM_FUNCTION_SIZE:
                continue

            blocks = self._get_basic_blocks(binary, func_addr)

            for block in blocks:
                if len(plan.blocks) >= self.max_blocks:
                    break

                can_move, reason = self._can_move_block(block)
                if not can_move:
                    logger.debug(f"Cannot move block: {reason}")
                    continue

                if not random.chance(self.probability):
                    continue

                target_section = self._select_target_section(block_id, self.num_sections)

                mobile_block = MobileBlock(
                    block_id=block_id,
                    original_address=block.get("addr", 0),
                    original_section=".text",
                    size=block.get("size", 0),
                    target_section=target_section,
                )

                jump_addr = block.get("jump", None)
                fail_addr = block.get("fail", None)

                if jump_addr:
                    mobile_block.successors.append(jump_addr)
                if fail_addr:
                    mobile_block.successors.append(fail_addr)

                plan.add_block(mobile_block)
                block_id += 1

        return plan

    def _safe_mobility_plan(self, binary: Any, functions: list[dict[str, Any]]) -> MobilityPlan:
        """Create a mobility plan only when exception metadata is readable."""
        exception_frames, unwind_error = _read_unwind_frames(binary)
        if unwind_error is not None:
            logger.warning("Skipping code mobility: %s", unwind_error)
            return MobilityPlan()
        return self._create_mobility_plan(binary, functions, exception_frames)

    @staticmethod
    def _restore_mobility_writes(binary: Any, touched: list[tuple[int, bytes, str]]) -> None:
        """Restore and verify every region touched by an incomplete relocation."""
        failures: list[Exception] = []
        for address, original, label in reversed(touched):
            try:
                binary.write_bytes(address, original)
            except Exception as error:
                failures.append(error)
            try:
                restored = binary.read_bytes(address, len(original)) == original
            except Exception as error:
                failures.append(error)
                restored = False
            if not restored:
                failures.append(OSError(f"code mobility {label} rollback failed at 0x{address:x}"))

        if failures:
            rollback_error = MutationRollbackError(
                "Code mobility rollback could not verify all modified bytes; binary must not be saved"
            )
            raise rollback_error from failures[0]

    def _validate_mobility_record(
        self,
        binary: Any,
        record: Any,
        touched: list[tuple[int, bytes, str]],
        target: str,
    ) -> bool:
        """Validate a committed relocation and restore every write on failure."""
        if self._validation_manager is None:
            return True
        try:
            outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
        except Exception:
            try:
                self._restore_mobility_writes(binary, touched)
            finally:
                self._records.pop()
            raise
        if outcome.passed:
            return True
        try:
            self._restore_mobility_writes(binary, touched)
        finally:
            self._records.pop()
        if self._rollback_policy == "fail-fast":
            raise RuntimeError("Mutation-level validation failed")
        logger.debug("Validation rejected %s code-mobility block at 0x%x", target, touched[-1][0])
        return False

    @classmethod
    def _write_mobility_transaction(
        cls,
        binary: Any,
        writes: list[tuple[int, bytes, bytes, str]],
    ) -> bool:
        """Preflight, apply, and verify related writes as one local transaction.

        This journal is deliberately independent of mutation-session checkpoints:
        architecture-specific direct writes must remain safe when ``apply`` is
        called without an engine/session wrapper.
        """
        ranges: list[tuple[int, int]] = []
        for address, payload, original, label in writes:
            if not payload or len(payload) != len(original):
                return False
            end = address + len(payload)
            if any(address < other_end and other_start < end for other_start, other_end in ranges):
                return False
            ranges.append((address, end))
            if binary.read_bytes(address, len(original)) != original:
                logger.debug("Skipping stale code mobility %s snapshot at 0x%x", label, address)
                return False

        touched: list[tuple[int, bytes, str]] = []
        for address, payload, original, label in writes:
            touched.append((address, original, label))
            try:
                write_succeeded = binary.write_bytes(address, payload)
                write_verified = binary.read_bytes(address, len(payload)) == payload
            except Exception:
                cls._restore_mobility_writes(binary, touched)
                raise
            if not write_succeeded or not write_verified:
                cls._restore_mobility_writes(binary, touched)
                return False
        return True

    def _interleave_blocks(self, blocks: list[MobileBlock], seed: int | None = None) -> list[MobileBlock]:
        return interleave_blocks(blocks, preserve_order=self.preserve_order, seed=seed)

    @staticmethod
    def _relocatable_block_disasm(binary: Any, block: MobileBlock) -> str | None:
        disasm = binary.get_function_disasm(block.original_address) or []
        block_end = block.original_address + block.size
        block_disasm = [
            instruction
            for instruction in disasm
            if isinstance(instruction.get("offset", instruction.get("addr")), int)
            and block.original_address <= instruction.get("offset", instruction.get("addr")) < block_end
        ]
        has_addresses = any(
            isinstance(instruction.get("offset", instruction.get("addr")), int) for instruction in disasm
        )
        if not block_disasm and has_addresses:
            return None
        instructions = block_disasm or disasm
        if not instructions_are_relocatable(instructions):
            return None
        return "; ".join(str(instruction.get("disasm", "")) for instruction in instructions[:3])

    @staticmethod
    def _x86_64_has_incoming_xrefs(binary: Any, block: MobileBlock) -> bool | None:  # noqa: PLR0911
        """Check every overwritten instruction boundary for incoming references.

        The entry address remains a valid target because it becomes a trampoline.
        Every other instruction is replaced with NOPs after the trampoline, so references
        into the block interior would otherwise land in changed or invalid code.
        A missing/unreadable xref result is treated as unknown and must fail closed.
        """
        if (
            not isinstance(block.size, int)
            or block.size <= _RELATIVE_JUMP_SIZE_BYTES
            or block.size > _MAX_X86_64_XREF_SCAN_SIZE
        ):
            return None
        try:
            command_json = getattr(getattr(binary, "r2", None), "cmdj", None)
            if not callable(command_json):
                return None
            disasm = binary.get_function_disasm(block.original_address) or []
            block_end = block.original_address + block.size
            instructions = []
            for instruction in disasm:
                if not isinstance(instruction, dict):
                    continue
                address = instruction.get("offset", instruction.get("addr"))
                if isinstance(address, int) and block.original_address <= address < block_end:
                    instructions.append(instruction)
            cursor = block.original_address
            targets: list[int] = []
            for instruction in instructions:
                target = instruction.get("offset", instruction.get("addr"))
                size = instruction.get("size")
                if target != cursor or not isinstance(size, int) or size <= 0:
                    return None
                targets.append(target)
                cursor += size
            if cursor != block_end:
                return None
            for target in targets[1:]:
                xrefs = command_json(f"axtj @ 0x{target:x}")
                if not isinstance(xrefs, list):
                    return None
                if xrefs:
                    return True
        except (AttributeError, BrokenPipeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        return False

    def apply(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0911, PLR0912, PLR0915
        """
        Apply code mobility transformation.

        Relocates basic blocks to code caves, replacing originals with
        trampolines. Each relocated block ends with a jump back to the
        instruction following the original block.
        """
        self._reset_random()
        logger.info("Applying code mobility")

        functions = binary.get_functions()
        if self._is_elf_arm32_architecture(binary):
            if self._is_elf_arm32_executable(binary):
                return self._apply_elf_arm32(binary, functions)
            logger.warning("Skipping unsupported ELF ARM code mobility input")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        if self._is_pe_armnt_thumb(binary):
            return self._apply_pe_armnt_thumb(binary, functions)
        if self._is_pe_arm64(binary):
            return self._apply_pe_arm64(binary, functions)
        if self._is_elf_arm64_architecture(binary):
            if self._is_elf_arm64_executable(binary):
                return self._apply_elf_arm64(binary, functions)
            logger.warning("Skipping unsupported ELF AArch64 code mobility input")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        if self._is_elf_x86_64_architecture(binary) and not self._is_elf_x86_64_executable(binary):
            logger.warning("Skipping unsupported ELF x86-64 code mobility input")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        if self._is_macho_arm64_object(binary):
            return self._apply_macho_arm64_object(binary, functions)
        if self._is_macho_arm32_object(binary):
            return self._apply_macho_arm32_object(binary, functions)
        plan = self._safe_mobility_plan(binary, functions)

        if not plan.blocks:
            logger.info("No blocks selected for mobility")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}

        interleaved_blocks = self._interleave_blocks(plan.blocks)

        caves = CaveFinder(binary).find_caves()
        cave_idx = 0
        blocks_moved = 0

        if self._session is not None:
            self._create_mutation_checkpoint("code_mobility")

        for block in interleaved_blocks:
            if block.size < _RELATIVE_JUMP_SIZE_BYTES:
                continue

            original_bytes = binary.read_bytes(block.original_address, block.size)
            if not original_bytes or len(original_bytes) < _RELATIVE_JUMP_SIZE_BYTES:
                continue

            disasm_text = self._relocatable_block_disasm(binary, block)
            if disasm_text is None:
                continue

            if self._is_elf_x86_64_architecture(binary):
                incoming_xrefs = self._x86_64_has_incoming_xrefs(binary, block)
                if incoming_xrefs is not False:
                    logger.debug(
                        "Skipping code mobility block at 0x%x with interior xrefs or unavailable xref data",
                        block.original_address,
                    )
                    continue

            needed = block.size + _RELATIVE_JUMP_SIZE_BYTES
            cave_addr = None
            while cave_idx < len(caves):
                c = caves[cave_idx]
                if c.size >= needed:
                    cave_addr = c.address
                    caves[cave_idx] = type(c)(
                        address=c.address + needed,
                        size=c.size - needed,
                        section=c.section,
                        is_executable=c.is_executable,
                    )
                    break
                cave_idx += 1

            if cave_addr is None:
                continue

            relocation = _relocation_bytes(block, cave_addr)
            if relocation is None:
                continue
            return_jmp, trampoline, nops = relocation
            cave_original = binary.read_bytes(cave_addr, needed)
            if len(cave_original) != needed or binary.read_bytes(block.original_address, block.size) != original_bytes:
                logger.debug("Skipping stale or unreadable code mobility snapshot at 0x%x", block.original_address)
                continue

            writes = [
                (cave_addr, original_bytes + return_jmp, cave_original, "cave"),
                (block.original_address, trampoline + nops, original_bytes, "entry"),
            ]
            structural_baseline: dict[str, Any] = {}
            if self._validation_manager is not None:
                structural_baseline = self._validation_manager.capture_structural_baseline(
                    binary, block.original_address
                )
            if not self._write_mobility_transaction(binary, writes):
                logger.warning(
                    "Code mobility write failed at 0x%x; relocation rolled back",
                    block.original_address,
                )
                continue

            record = self._record_mutation(
                function_address=block.original_address,
                start_address=block.original_address,
                end_address=block.original_address + block.size,
                original_bytes=original_bytes,
                mutated_bytes=trampoline + nops,
                original_disasm=disasm_text,
                mutated_disasm=f"jmp 0x{cave_addr:x} (relocated block)",
                mutation_kind="code_mobility",
                metadata={"cave_address": cave_addr, "structural_baseline": structural_baseline},
            )
            if self._validation_manager is not None:
                touched = [
                    (cave_addr, cave_original, "cave"),
                    (block.original_address, original_bytes, "entry"),
                ]
                if not self._validate_mobility_record(binary, record, touched, "code-mobility"):
                    continue
            blocks_moved += 1

        total_size = sum(b.size for b in interleaved_blocks)
        return {
            "blocks_moved": blocks_moved,
            "sections_created": 0,
            "avg_block_size": total_size // max(len(interleaved_blocks), 1),
        }

    @staticmethod
    def _is_elf_x86_64_architecture(binary: Any) -> bool:
        """Recognize ELF x86-64 before applying generic executable relocation."""
        try:
            architecture = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return bool(
            architecture.get("format") in {"ELF", "ELF64"}
            and architecture.get("arch") == "x86"
            and architecture.get("bits") == ARCH_BITS_64
            and architecture.get("endian") == "little"
        )

    @staticmethod
    def _is_elf_x86_64_executable(binary: Any) -> bool:
        """Accept only ELF ET_EXEC; ET_DYN and ET_REL need separate relocation support."""
        if not CodeMobilityPass._is_elf_x86_64_architecture(binary):
            return False
        try:
            file_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return file_type in {"EXEC (Executable file)", "Executable file"}

    @staticmethod
    def _is_elf_arm64_architecture(binary: Any) -> bool:
        """Recognize ELF64 AArch64 so unsupported inputs cannot enter generic x86 relocation."""
        try:
            architecture = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return bool(
            architecture.get("format") in {"ELF", "ELF64"}
            and architecture.get("arch") in {"arm", "arm64", "aarch64"}
            and architecture.get("bits") == _ARM64_BITS
            and architecture.get("endian") == "little"
        )

    @staticmethod
    def _is_elf_arm64_executable(binary: Any) -> bool:
        """Match only little-endian ELF64 AArch64 ET_EXEC images."""
        if not CodeMobilityPass._is_elf_arm64_architecture(binary):
            return False
        try:
            file_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return file_type in {"EXEC (Executable file)", "Executable file"}

    @staticmethod
    def _is_elf_arm32_architecture(binary: Any) -> bool:
        """Recognize ELF32 ARM; A32-only instruction checks reject Thumb functions later."""
        try:
            architecture = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return bool(
            architecture.get("format") in {"ELF", "ELF32"}
            and architecture.get("arch") == "arm"
            and architecture.get("bits") == _ARM32_BITS
            and architecture.get("endian") == "little"
        )

    @staticmethod
    def _is_elf_arm32_executable(binary: Any) -> bool:
        """Match only little-endian ELF32 ARM ET_EXEC images."""
        if not CodeMobilityPass._is_elf_arm32_architecture(binary):
            return False
        try:
            file_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return file_type in {"EXEC (Executable file)", "Executable file"}

    @staticmethod
    def _elf_arm32_text_range_if_safe(binary: Any) -> dict[str, Any] | None:  # noqa: PLR0911, PLR0912, PLR0915
        """Return a uniquely mapped static ELF32 A32 .text range or fail closed."""
        try:
            raw = Path(binary.path).read_bytes()
        except (AttributeError, OSError, TypeError, ValueError):
            return None
        if len(raw) < _ELF32_HEADER_SIZE or raw[:6] != b"\x7fELF\x01\x01" or raw[6] != 1:
            return None
        try:
            header = struct.unpack_from("<16sHHIIIIIHHHHHH", raw, 0)
            elf_type, machine = header[1:3]
            phoff, shoff = header[5:7]
            ehsize, phentsize, phnum, shentsize, shnum, shstrndx = header[8:14]
            if (
                elf_type != _ELF_ET_EXEC
                or machine != _ELF_ARM_MACHINE
                or ehsize != _ELF32_HEADER_SIZE
                or phentsize != _ELF32_PROGRAM_HEADER_SIZE
                or shentsize != _ELF32_SECTION_HEADER_SIZE
                or not 0 < phnum <= _ELF32_MAX_PROGRAM_HEADERS
                or not 0 < shnum <= _ELF32_MAX_SECTION_HEADERS
                or shstrndx >= shnum
                or phoff > len(raw)
                or phnum * phentsize > len(raw) - phoff
                or shoff > len(raw)
                or shnum * shentsize > len(raw) - shoff
            ):
                return None
            program_headers: list[dict[str, int]] = []
            for index in range(phnum):
                p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
                    "<IIIIIIII", raw, phoff + index * phentsize
                )
                if (
                    p_offset > len(raw)
                    or p_filesz > len(raw) - p_offset
                    or p_filesz > p_memsz
                    or p_vaddr + p_memsz > 1 << 32
                    or (p_align not in {0, 1} and p_align & (p_align - 1))
                    or (p_align not in {0, 1} and p_offset % p_align != p_vaddr % p_align)
                    or p_type in _ELF_FORBIDDEN_PROGRAM_TYPES
                ):
                    return None
                program_headers.append(
                    {
                        "type": p_type,
                        "flags": p_flags,
                        "offset": p_offset,
                        "vaddr": p_vaddr,
                        "filesz": p_filesz,
                        "memsz": p_memsz,
                    }
                )
            sections: list[dict[str, int]] = []
            for index in range(shnum):
                name_offset, section_type, flags, address, offset, size, link, _info, alignment, _entsize = (
                    struct.unpack_from("<IIIIIIIIII", raw, shoff + index * shentsize)
                )
                if (section_type != _ELF_SHT_NOBITS and (offset > len(raw) or size > len(raw) - offset)) or (
                    link >= shnum and link != 0
                ):
                    return None
                sections.append(
                    {
                        "name_offset": name_offset,
                        "type": section_type,
                        "flags": flags,
                        "address": address,
                        "offset": offset,
                        "size": size,
                        "link": link,
                        "alignment": alignment,
                        "entsize": _entsize,
                    }
                )
            strings = sections[shstrndx]
            if strings["type"] == _ELF_SHT_NOBITS:
                return None
            string_data = raw[strings["offset"] : strings["offset"] + strings["size"]]

            def section_name(section: dict[str, int]) -> str | None:
                start = section["name_offset"]
                if start >= len(string_data):
                    return None
                end = string_data.find(b"\0", start)
                return string_data[start:end].decode("ascii", errors="strict") if end >= 0 else None

            named = [(section_name(section), section) for section in sections]
            if any(name is None for name, _ in named) or any(
                section["type"] in _ELF_FORBIDDEN_SECTION_TYPES or str(name).lower() in _UNWIND_SECTION_NAMES_LOWER
                for name, section in named
            ):
                return None
            text_sections = [
                section
                for name, section in named
                if name == ".text"
                and section["type"] == _ELF_SHT_PROGBITS
                and section["flags"] == (_ELF_SHF_ALLOC | _ELF_SHF_EXECINSTR)
                and section["size"] > 0
            ]
            if len(text_sections) != 1:
                return None
            text = text_sections[0]
            vstart, vend = text["address"], text["address"] + text["size"]
            fstart, fend = text["offset"], text["offset"] + text["size"]
            if (
                vend > 1 << 32
                or fend > len(raw)
                or vstart % _ARM32_INSTRUCTION_SIZE_BYTES
                or fstart % _ARM32_INSTRUCTION_SIZE_BYTES
                or text["size"] % _ARM32_INSTRUCTION_SIZE_BYTES
                or text["alignment"] < _ARM32_INSTRUCTION_SIZE_BYTES
            ):
                return None
            loads = [segment for segment in program_headers if segment["type"] == _ELF_PT_LOAD]
            text_loads = [
                segment
                for segment in loads
                if segment["flags"] & _ELF_PF_X
                and not segment["flags"] & 0x2
                and segment["offset"] <= fstart
                and fend <= segment["offset"] + segment["filesz"]
                and segment["vaddr"] <= vstart
                and vend <= segment["vaddr"] + segment["filesz"]
                and segment["vaddr"] + fstart - segment["offset"] == vstart
            ]
            if len(text_loads) != 1:
                return None
            text_load = text_loads[0]
            file_pages = (fstart // _ELF_PAGE_SIZE, (fend - 1) // _ELF_PAGE_SIZE)
            virtual_pages = (vstart // _ELF_PAGE_SIZE, (vend - 1) // _ELF_PAGE_SIZE)
            for segment in loads:
                if segment is text_load:
                    continue
                if segment["filesz"]:
                    other_file = (
                        segment["offset"] // _ELF_PAGE_SIZE,
                        (segment["offset"] + segment["filesz"] - 1) // _ELF_PAGE_SIZE,
                    )
                    if max(file_pages[0], other_file[0]) <= min(file_pages[1], other_file[1]):
                        return None
                if segment["memsz"]:
                    other_virtual = (
                        segment["vaddr"] // _ELF_PAGE_SIZE,
                        (segment["vaddr"] + segment["memsz"] - 1) // _ELF_PAGE_SIZE,
                    )
                    if max(virtual_pages[0], other_virtual[0]) <= min(virtual_pages[1], other_virtual[1]):
                        return None
            if binary.read_bytes(vstart, text["size"]) != raw[fstart:fend]:
                return None
            symbol_ranges = _elf_symbol_ranges_if_safe(raw, sections, vstart, vend, bits=_ARM32_BITS)
            if symbol_ranges is None:
                return None
            reserved_ranges, strong_symbol_ranges = symbol_ranges
            entry = header[4]
            if entry & 1:
                return None
            if vstart <= entry < vend:
                entry_range = (entry, min(entry + _ARM32_INSTRUCTION_SIZE_BYTES, vend))
                reserved_ranges.append(entry_range)
                strong_symbol_ranges.append(entry_range)
            return {
                "vaddr": vstart,
                "paddr": fstart,
                "size": text["size"],
                "vsize": text["size"],
                "perm": "r-x",
                "reserved_ranges": reserved_ranges,
                "strong_reserved_ranges": strong_symbol_ranges,
            }
        except (
            IndexError,
            OverflowError,
            struct.error,
            UnicodeDecodeError,
            AttributeError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ):
            return None

    @staticmethod
    def _elf_arm64_text_range_if_safe(binary: Any) -> dict[str, Any] | None:  # noqa: PLR0911, PLR0912, PLR0915
        """Return a uniquely mapped static ELF64 AArch64 .text or fail closed.

        shortcut: only ELF64 little-endian ET_EXEC with ordinary bounded tables, one executable
        PT_LOAD for .text, and 4 KiB page-alias checks; upgrade when broader ELF layouts are needed.
        """
        try:
            raw = Path(binary.path).read_bytes()
        except (AttributeError, OSError, TypeError, ValueError):
            return None
        if len(raw) < _ELF64_HEADER_SIZE or raw[:4] != b"\x7fELF" or raw[4:6] != b"\x02\x01" or raw[6] != 1:
            return None

        try:
            header = struct.unpack_from("<16sHHIQQQIHHHHHH", raw, 0)
            elf_type, machine = header[1], header[2]
            phoff, shoff = header[5], header[6]
            ehsize, phentsize, phnum, shentsize, shnum, shstrndx = header[8:14]
            if (
                elf_type != _ELF_ET_EXEC
                or machine != _ELF_AARCH64_MACHINE
                or ehsize != _ELF64_HEADER_SIZE
                or phentsize != _ELF64_PROGRAM_HEADER_SIZE
                or shentsize != _ELF64_SECTION_HEADER_SIZE
                or not 0 < phnum <= _ELF64_MAX_PROGRAM_HEADERS
                or not 0 < shnum <= _ELF64_MAX_SECTION_HEADERS
                or shstrndx >= shnum
                or phoff > len(raw)
                or phnum * phentsize > len(raw) - phoff
                or shoff > len(raw)
                or shnum * shentsize > len(raw) - shoff
            ):
                return None

            program_headers: list[dict[str, int]] = []
            for index in range(phnum):
                values = struct.unpack_from("<IIQQQQQQ", raw, phoff + index * phentsize)
                p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_align = values
                if (
                    p_offset > len(raw)
                    or p_filesz > len(raw) - p_offset
                    or p_filesz > p_memsz
                    or p_vaddr > (1 << 64) - p_memsz
                    or (p_align not in {0, 1} and p_align & (p_align - 1))
                    or (p_align not in {0, 1} and p_offset % p_align != p_vaddr % p_align)
                ):
                    return None
                if p_type in _ELF_FORBIDDEN_PROGRAM_TYPES:
                    return None
                program_headers.append(
                    {
                        "type": p_type,
                        "flags": p_flags,
                        "offset": p_offset,
                        "vaddr": p_vaddr,
                        "filesz": p_filesz,
                        "memsz": p_memsz,
                        "align": p_align,
                    }
                )

            sections: list[dict[str, int]] = []
            for index in range(shnum):
                values = struct.unpack_from("<IIQQQQIIQQ", raw, shoff + index * shentsize)
                name_offset, section_type, flags, address, offset, size, link, _info, alignment, _entsize = values
                if section_type != _ELF_SHT_NOBITS and (offset > len(raw) or size > len(raw) - offset):
                    return None
                if link >= shnum and link != 0:
                    return None
                sections.append(
                    {
                        "name_offset": name_offset,
                        "type": section_type,
                        "flags": flags,
                        "address": address,
                        "offset": offset,
                        "size": size,
                        "link": link,
                        "alignment": alignment,
                        "entsize": _entsize,
                    }
                )
            string_section = sections[shstrndx]
            if string_section["type"] == _ELF_SHT_NOBITS:
                return None
            string_data = raw[string_section["offset"] : string_section["offset"] + string_section["size"]]

            def section_name(section: dict[str, int]) -> str | None:
                start = section["name_offset"]
                if start >= len(string_data):
                    return None
                end = string_data.find(b"\x00", start)
                if end < 0:
                    return None
                return string_data[start:end].decode("ascii", errors="strict")

            named_sections = [(section_name(section), section) for section in sections]
            if any(name is None for name, _section in named_sections):
                return None
            if any(
                section["type"] in _ELF_FORBIDDEN_SECTION_TYPES or str(name).lower() in _UNWIND_SECTION_NAMES_LOWER
                for name, section in named_sections
            ):
                return None
            text_sections = [
                section
                for name, section in named_sections
                if name == ".text"
                and section["type"] == _ELF_SHT_PROGBITS
                and section["flags"] == (_ELF_SHF_ALLOC | _ELF_SHF_EXECINSTR)
                and section["size"] > 0
            ]
            if len(text_sections) != 1:
                return None
            text = text_sections[0]
            text_vstart = text["address"]
            text_vend = text_vstart + text["size"]
            text_fstart = text["offset"]
            text_fend = text_fstart + text["size"]
            if (
                text_vend > 1 << 64
                or text_fend > len(raw)
                or text_vstart % _ARM64_INSTRUCTION_SIZE_BYTES
                or text_fstart % _ARM64_INSTRUCTION_SIZE_BYTES
                or text["size"] % _ARM64_INSTRUCTION_SIZE_BYTES
                or text["alignment"] < _ARM64_INSTRUCTION_SIZE_BYTES
            ):
                return None

            load_segments = [segment for segment in program_headers if segment["type"] == _ELF_PT_LOAD]
            text_loads = [
                segment
                for segment in load_segments
                if segment["flags"] & _ELF_PF_X
                and not segment["flags"] & 0x2
                and segment["offset"] <= text_fstart
                and text_fend <= segment["offset"] + segment["filesz"]
                and segment["vaddr"] <= text_vstart
                and text_vend <= segment["vaddr"] + segment["filesz"]
                and segment["vaddr"] + (text_fstart - segment["offset"]) == text_vstart
            ]
            if len(text_loads) != 1:
                return None
            text_load = text_loads[0]
            # Reject page aliases with other load segments: either file bytes or virtual
            # addresses sharing the text page could make a cave overlap live mapped content.
            text_file_pages = (text_fstart // _ELF_PAGE_SIZE, (text_fend - 1) // _ELF_PAGE_SIZE)
            text_virtual_pages = (text_vstart // _ELF_PAGE_SIZE, (text_vend - 1) // _ELF_PAGE_SIZE)
            for segment in load_segments:
                if segment is text_load or segment["filesz"] == 0:
                    continue
                file_pages = (
                    segment["offset"] // _ELF_PAGE_SIZE,
                    (segment["offset"] + segment["filesz"] - 1) // _ELF_PAGE_SIZE,
                )
                virtual_pages = (
                    segment["vaddr"] // _ELF_PAGE_SIZE,
                    (segment["vaddr"] + segment["memsz"] - 1) // _ELF_PAGE_SIZE,
                )
                if max(text_file_pages[0], file_pages[0]) <= min(text_file_pages[1], file_pages[1]) or max(
                    text_virtual_pages[0], virtual_pages[0]
                ) <= min(text_virtual_pages[1], virtual_pages[1]):
                    return None
            if binary.read_bytes(text_vstart, text["size"]) != raw[text_fstart:text_fend]:
                return None
            symbol_ranges = _elf_symbol_ranges_if_safe(raw, sections, text_vstart, text_vend, bits=_ARM64_BITS)
            if symbol_ranges is None:
                return None
            reserved_ranges, strong_symbol_ranges = symbol_ranges
            entry = header[4]
            if text_vstart <= entry < text_vend:
                entry_range = (entry, min(entry + _ARM64_INSTRUCTION_SIZE_BYTES, text_vend))
                reserved_ranges.append(entry_range)
                strong_symbol_ranges.append(entry_range)
            return {
                "vaddr": text_vstart,
                "paddr": text_fstart,
                "size": text["size"],
                "vsize": text["size"],
                "perm": "r-x",
                "reserved_ranges": reserved_ranges,
                "strong_reserved_ranges": strong_symbol_ranges,
            }
        except (
            IndexError,
            OverflowError,
            struct.error,
            UnicodeDecodeError,
            AttributeError,
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
        ):
            return None

    @staticmethod
    def _is_pe_arm64(binary: Any) -> bool:
        try:
            architecture = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return bool(
            architecture.get("format") == "PE32+"
            and architecture.get("machine") == "ARM64"
            and architecture.get("bits") == _ARM64_BITS
            and architecture.get("endian") == "little"
        )

    @staticmethod
    def _is_pe_armnt_thumb(binary: Any) -> bool:
        try:
            architecture = binary.get_arch_info()
            header = read_pe_header(binary.path)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return bool(
            architecture.get("format") == "PE32"
            and architecture.get("arch") == "arm"
            and architecture.get("bits") == _ARMNT_BITS
            and architecture.get("endian") == "little"
            and header is not None
            and header.get("machine") == _PE_ARMNT_MACHINE
        )

    @staticmethod
    def _is_macho_arm64_object(binary: Any) -> bool:
        try:
            architecture = binary.get_arch_info()
            file_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return bool(
            architecture.get("format") == "MACH064"
            and architecture.get("arch") == "arm"
            and architecture.get("bits") == _ARM64_BITS
            and architecture.get("endian") == "little"
            and file_type == "Relocatable object"
        )

    @staticmethod
    def _is_macho_arm32_object(binary: Any) -> bool:
        try:
            architecture = binary.get_arch_info()
            file_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return bool(
            architecture.get("format") in {"MACH0", "MACH032"}
            and architecture.get("arch") == "arm"
            and architecture.get("bits") == _ARM32_BITS
            and architecture.get("endian") == "little"
            and file_type == "Relocatable object"
        )

    @staticmethod
    def _pe_arm64_has_no_relocations(binary: Any) -> bool:
        if not LIEF_AVAILABLE:
            return False
        try:
            image = PEHandler(binary.path)._parse_lief()
        except (OSError, RuntimeError, TypeError, ValueError):
            return False
        if image is None:
            return False
        try:
            return bool(
                int(image.header.machine) == _PE_ARM64_MACHINE
                and not int(image.header.characteristics) & 0x2000
                and not image.has_relocations
            )
        except (AttributeError, TypeError, ValueError, OverflowError):
            return False

    @staticmethod
    def _pe_armnt_thumb_has_no_relocations(binary: Any) -> bool:
        if not LIEF_AVAILABLE:
            return False
        try:
            image = PEHandler(binary.path)._parse_lief()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        if image is None:
            return False
        try:
            image_base = int(image.optional_header.imagebase)
            image_size = int(image.optional_header.sizeof_image)
            characteristics = int(image.header.characteristics)
            return bool(
                int(image.header.machine) == _PE_ARMNT_MACHINE
                and int(image.optional_header.magic) == _PE32_MAGIC
                and not characteristics & _PE_DLL_CHARACTERISTIC
                and not image.has_relocations
                and image_base > 0
                and image_base % 0x10000 == 0
                and image_base + image_size <= 1 << 32
            )
        except (AttributeError, TypeError, ValueError, OverflowError):
            return False

    @staticmethod
    def _thumb_branch(source: int, target: int) -> bytes | None:
        delta = target - (source + 4)
        if delta % _THUMB_INSTRUCTION_SIZE_BYTES:
            return None
        immediate = delta // _THUMB_INSTRUCTION_SIZE_BYTES
        if not _THUMB_BRANCH_IMMEDIATE_MIN <= immediate <= _THUMB_BRANCH_IMMEDIATE_MAX:
            return None
        return (0xE000 | (immediate & 0x7FF)).to_bytes(_THUMB_INSTRUCTION_SIZE_BYTES, "little")

    @staticmethod
    def _thumb_nop_caves(binary: Any, text: dict[str, Any]) -> list[CodeCave]:
        """Find file-backed runs of genuine 16-bit Thumb NOPs in executable .text."""
        start = text.get("vaddr")
        raw_size = text.get("size")
        virtual_size = text.get("vsize", raw_size)
        if not isinstance(start, int) or not isinstance(raw_size, int) or not isinstance(virtual_size, int):
            return []
        size = min(raw_size, virtual_size)
        if start % _THUMB_INSTRUCTION_SIZE_BYTES or size < _THUMB_INSTRUCTION_SIZE_BYTES:
            return []
        try:
            data = binary.read_bytes(start, size)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return []
        if len(data) != size:
            return []

        caves: list[CodeCave] = []
        run_start: int | None = None
        for offset in range(0, size, _THUMB_INSTRUCTION_SIZE_BYTES):
            instruction = data[offset : offset + _THUMB_INSTRUCTION_SIZE_BYTES]
            if instruction == _THUMB_NOP:
                if run_start is None:
                    run_start = offset
            elif run_start is not None:
                caves.append(CodeCave(start + run_start, offset - run_start, ".text", True))
                run_start = None
        if run_start is not None:
            caves.append(CodeCave(start + run_start, size - run_start, ".text", True))
        return caves

    @staticmethod
    def _thumb_block_instructions(
        binary: Any, block: dict[str, Any], text_start: int, text_end: int
    ) -> list[dict[str, Any]] | None:
        address = block.get("addr")
        size = block.get("size")
        if (
            not isinstance(address, int)
            or not isinstance(size, int)
            or size < _THUMB_INSTRUCTION_SIZE_BYTES
            or size > _THUMB_MAX_BLOCK_SIZE_BYTES
            or size % _THUMB_INSTRUCTION_SIZE_BYTES
            or address % _THUMB_INSTRUCTION_SIZE_BYTES
            or not text_start <= address < address + size <= text_end
        ):
            return None
        try:
            disassembly = binary.get_function_disasm(address) or []
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        instructions = [
            instruction
            for instruction in disassembly
            if isinstance(instruction.get("offset", instruction.get("addr")), int)
            and address <= instruction.get("offset", instruction.get("addr")) < address + size
        ]
        if not instructions:
            return None
        cursor = address
        for index, instruction in enumerate(instructions):
            instruction_address = instruction.get("offset", instruction.get("addr"))
            disasm = str(instruction.get("disasm", "")).lower().strip()
            mnemonic, _, operands = disasm.partition(" ")
            is_return = mnemonic == "bx" and operands.strip() in {"lr", "r14"}
            if (
                instruction_address != cursor
                or instruction.get("size") != _THUMB_INSTRUCTION_SIZE_BYTES
                or instruction.get("reloc") is not False
                or (index == len(instructions) - 1 and not is_return)
                or (index < len(instructions) - 1 and mnemonic not in _THUMB_RELOCATABLE_MNEMONICS)
                or "[" in operands
                or "pc" in operands
                or "sp" in operands
            ):
                return None
            cursor += _THUMB_INSTRUCTION_SIZE_BYTES
        if cursor != address + size:
            return None
        return instructions

    @staticmethod
    def _thumb_has_incoming_xrefs(binary: Any, address: int, size: int, *, include_entry: bool) -> bool | None:
        start = address if include_entry else address + _THUMB_INSTRUCTION_SIZE_BYTES
        try:
            for target in range(start, address + size, _THUMB_INSTRUCTION_SIZE_BYTES):
                xrefs = binary.r2.cmdj(f"axtj @ 0x{target:x}")
                if not isinstance(xrefs, list):
                    return None
                if xrefs:
                    return True
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        return False

    def _apply_pe_armnt_thumb(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any]:  # noqa: PLR0912
        """Move one 16-bit register-only return block into an unreferenced .text NOP run."""
        # shortcut: no PE relocation/unwind repair; only direct Thumb branches inside one section.
        if not self._pe_armnt_thumb_has_no_relocations(binary):
            logger.warning("Skipping PE ARMNT Thumb code mobility for relocated or unreadable images")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}

        try:
            sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        text = next(
            (
                section
                for section in sections
                if section.get("name") == ".text" and "x" in str(section.get("perm", "")).lower()
            ),
            None,
        )
        if text is None or any(
            str(section.get("name", "")).rstrip("\x00").lower() in {".pdata", ".xdata", ".arm.exidx", ".arm.extab"}
            and int(section.get("size", 0)) > 0
            for section in sections
        ):
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        text_start = text.get("vaddr")
        raw_size = text.get("size")
        virtual_size = text.get("vsize", raw_size)
        if not all(isinstance(value, int) for value in (text_start, raw_size, virtual_size)):
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        text_end = text_start + min(raw_size, virtual_size)
        caves = self._thumb_nop_caves(binary, text)
        candidates = [
            block
            for function in functions
            if MINIMUM_FUNCTION_SIZE <= int(function.get("size", 0)) <= _THUMB_MAX_BLOCK_SIZE_BYTES
            for block in self._get_basic_blocks(binary, int(function.get("addr", 0)))
            if self._can_move_block(block)[0]
        ]
        for block in candidates:
            address = block.get("addr")
            size = block.get("size")
            if not isinstance(address, int) or not isinstance(size, int):
                continue
            instructions = self._thumb_block_instructions(binary, block, text_start, text_end)
            if (
                instructions is None
                or self._thumb_has_incoming_xrefs(binary, address, size, include_entry=False) is not False
                or not random.chance(self.probability)
            ):
                continue
            original = binary.read_bytes(address, size)
            if len(original) != size:
                continue
            for cave in caves:
                if (
                    cave.size < size
                    or not text_start <= cave.address < cave.address + size <= text_end
                    or self._thumb_has_incoming_xrefs(binary, cave.address, size, include_entry=True) is not False
                ):
                    continue
                cave_bytes = binary.read_bytes(cave.address, size)
                if cave_bytes != _THUMB_NOP * (size // _THUMB_INSTRUCTION_SIZE_BYTES):
                    continue
                branch = self._thumb_branch(address, cave.address)
                if branch is None:
                    continue
                padding_size = (size - _THUMB_INSTRUCTION_SIZE_BYTES) // _THUMB_INSTRUCTION_SIZE_BYTES
                trampoline = branch + _THUMB_NOP * padding_size
                structural_baseline = {}
                if self._validation_manager is not None:
                    structural_baseline = self._validation_manager.capture_structural_baseline(binary, address)
                if not self._write_mobility_transaction(
                    binary,
                    [
                        (cave.address, original, cave_bytes, "cave"),
                        (address, trampoline, original, "entry"),
                    ],
                ):
                    continue
                disasm_text = "; ".join(str(instruction.get("disasm", "")) for instruction in instructions)
                record = self._record_mutation(
                    function_address=address,
                    start_address=address,
                    end_address=address + size - 1,
                    original_bytes=original,
                    mutated_bytes=trampoline,
                    original_disasm=disasm_text,
                    mutated_disasm=f"b 0x{cave.address:x} (relocated Thumb block)",
                    mutation_kind="code_mobility",
                    metadata={
                        "cave_address": cave.address,
                        "architecture_mode": "Thumb",
                        "structural_baseline": structural_baseline,
                    },
                )
                touched = [
                    (cave.address, bytes(cave_bytes), "cave"),
                    (address, bytes(original), "entry"),
                ]
                if not self._validate_pe_armnt_thumb_relocation(binary, record, touched):
                    continue
                return {"blocks_moved": 1, "sections_created": 0, "avg_block_size": size}
        return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}

    def _validate_pe_armnt_thumb_relocation(
        self,
        binary: Any,
        record: Any,
        touched: list[tuple[int, bytes, str]],
    ) -> bool:
        """Validate a PE ARMNT Thumb relocation and roll back both write sites on failure."""
        if self._validation_manager is None:
            return True
        try:
            outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
        except Exception:
            try:
                self._restore_mobility_writes(binary, touched)
            finally:
                self._records.pop()
            raise
        if outcome.passed:
            return True
        try:
            self._restore_mobility_writes(binary, touched)
        finally:
            self._records.pop()
        if self._rollback_policy == "fail-fast":
            raise RuntimeError("Mutation-level validation failed")
        logger.debug("Validation rejected PE ARMNT Thumb code-mobility block at 0x%x", touched[-1][0])
        return False

    @staticmethod
    def _arm64_branch(source: int, target: int) -> bytes | None:
        delta = target - source
        if delta % _ARM64_INSTRUCTION_SIZE_BYTES:
            return None
        immediate = delta // _ARM64_INSTRUCTION_SIZE_BYTES
        if not _ARM64_BRANCH_IMMEDIATE_MIN <= immediate <= _ARM64_BRANCH_IMMEDIATE_MAX:
            return None
        return (0x14000000 | (immediate & 0x03FFFFFF)).to_bytes(_ARM64_INSTRUCTION_SIZE_BYTES, "little")

    @staticmethod
    def _arm64_block_instructions(
        binary: Any, block: dict[str, Any], text_start: int, text_end: int
    ) -> list[dict[str, Any]] | None:
        address = block.get("addr")
        size = block.get("size")
        if (
            not isinstance(address, int)
            or not isinstance(size, int)
            or size < _ARM64_INSTRUCTION_SIZE_BYTES
            or size > _ARM64_MAX_BLOCK_SIZE_BYTES
            or size % _ARM64_INSTRUCTION_SIZE_BYTES
            or address % _ARM64_INSTRUCTION_SIZE_BYTES
            or not text_start <= address < address + size <= text_end
        ):
            return None
        try:
            disassembly = binary.get_function_disasm(address) or []
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        instructions = [
            instruction
            for instruction in disassembly
            if isinstance(instruction.get("offset", instruction.get("addr")), int)
            and address <= instruction.get("offset", instruction.get("addr")) < address + size
        ]
        if not instructions:
            return None
        cursor = address
        for instruction in instructions:
            instruction_address = instruction.get("offset", instruction.get("addr"))
            mnemonic = str(instruction.get("disasm", "")).split(maxsplit=1)[0].lower()
            if (
                instruction_address != cursor
                or instruction.get("size") != _ARM64_INSTRUCTION_SIZE_BYTES
                or instruction.get("reloc") is not False
                or mnemonic not in _ARM64_RELOCATABLE_MNEMONICS
                or "[" in str(instruction.get("disasm", ""))
            ):
                return None
            cursor += _ARM64_INSTRUCTION_SIZE_BYTES
        if cursor != address + size or str(instructions[-1].get("disasm", "")).split(maxsplit=1)[0].lower() != "ret":
            return None
        return instructions

    @staticmethod
    def _arm64_has_incoming_xrefs(binary: Any, address: int, size: int, *, include_entry: bool) -> bool | None:
        start = address if include_entry else address + _ARM64_INSTRUCTION_SIZE_BYTES
        try:
            for target in range(start, address + size, _ARM64_INSTRUCTION_SIZE_BYTES):
                xrefs = binary.r2.cmdj(f"axtj @ 0x{target:x}")
                if not isinstance(xrefs, list):
                    return None
                if xrefs:
                    return True
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        return False

    @staticmethod
    def _arm64_zero_caves(
        binary: Any,
        text: dict[str, Any],
        reserved_ranges: tuple[tuple[int, int], ...] | list[tuple[int, int]] = (),
    ) -> list[CodeCave]:
        """Find file-backed, aligned zero words in executable .text."""
        start = text.get("vaddr")
        raw_size = text.get("size")
        virtual_size = text.get("vsize", raw_size)
        if not isinstance(start, int) or not isinstance(raw_size, int) or not isinstance(virtual_size, int):
            return []
        size = min(raw_size, virtual_size)
        if start % _ARM64_INSTRUCTION_SIZE_BYTES or size < _ARM64_INSTRUCTION_SIZE_BYTES:
            return []
        try:
            data = binary.read_bytes(start, size)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return []
        if len(data) != size:
            return []

        caves: list[CodeCave] = []
        run_start: int | None = None
        for offset in range(0, size, _ARM64_INSTRUCTION_SIZE_BYTES):
            word = data[offset : offset + _ARM64_INSTRUCTION_SIZE_BYTES]
            address = start + offset
            reserved = any(
                address < end and start_range < address + _ARM64_INSTRUCTION_SIZE_BYTES
                for start_range, end in reserved_ranges
            )
            if word == bytes(_ARM64_INSTRUCTION_SIZE_BYTES) and not reserved:
                if run_start is None:
                    run_start = offset
            elif run_start is not None:
                caves.append(CodeCave(start + run_start, offset - run_start, ".text", True))
                run_start = None
        if run_start is not None:
            caves.append(CodeCave(start + run_start, size - run_start, ".text", True))
        return caves

    def _apply_macho_arm64_object(  # noqa: PLR0912
        self, binary: Any, functions: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Move one terminal register-only block into a zero cave in Mach-O __text."""
        # shortcut: MH_OBJECT terminal blocks and zero caves only; relocations and unwind repair are unsupported.
        try:
            sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        text = next(
            (
                section
                for section in sections
                if str(section.get("name", "")).endswith("__text") and "x" in str(section.get("perm", "")).lower()
            ),
            None,
        )
        if text is None or any(
            str(section.get("name", "")).lower().endswith(("__eh_frame", "__compact_unwind", "__unwind_info"))
            and int(section.get("size", 0)) > 0
            for section in sections
        ):
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        text_start = int(text["vaddr"])
        text_end = text_start + min(int(text.get("size", 0)), int(text.get("vsize") or text.get("size", 0)))
        caves = self._arm64_zero_caves(binary, text)
        candidates = [
            block
            for function in functions
            if MINIMUM_FUNCTION_SIZE <= int(function.get("size", 0)) <= _ARM64_MAX_BLOCK_SIZE_BYTES
            for block in self._get_basic_blocks(binary, int(function.get("addr", 0)))
            if self._can_move_block(block)[0] and random.chance(self.probability)
        ]
        for block in candidates:
            address = int(block["addr"])
            size = int(block["size"])
            instructions = self._arm64_block_instructions(binary, block, text_start, text_end)
            if (
                instructions is None
                or self._arm64_has_incoming_xrefs(binary, address, size, include_entry=False) is not False
            ):
                continue
            original = binary.read_bytes(address, size)
            if len(original) != size:
                continue
            for cave in caves:
                if cave.size < size or not text_start <= cave.address < cave.address + size <= text_end:
                    continue
                if self._arm64_has_incoming_xrefs(binary, cave.address, size, include_entry=True) is not False:
                    continue
                cave_bytes = binary.read_bytes(cave.address, size)
                if cave_bytes != bytes(size):
                    continue
                branch = self._arm64_branch(address, cave.address)
                if branch is None:
                    continue
                trampoline = branch + _ARM64_NOP * (size // _ARM64_INSTRUCTION_SIZE_BYTES - 1)
                structural_baseline: dict[str, Any] = {}
                if self._validation_manager is not None:
                    structural_baseline = self._validation_manager.capture_structural_baseline(binary, address)
                if not self._write_mobility_transaction(
                    binary,
                    [
                        (cave.address, original, cave_bytes, "cave"),
                        (address, trampoline, original, "entry"),
                    ],
                ):
                    continue
                disasm_text = "; ".join(str(instruction.get("disasm", "")) for instruction in instructions)
                record = self._record_mutation(
                    function_address=address,
                    start_address=address,
                    end_address=address + size - 1,
                    original_bytes=original,
                    mutated_bytes=trampoline,
                    original_disasm=disasm_text,
                    mutated_disasm=f"b 0x{cave.address:x} (relocated terminal block)",
                    mutation_kind="code_mobility",
                    metadata={
                        "cave_address": cave.address,
                        "architecture_mode": "AArch64",
                        "structural_baseline": structural_baseline,
                    },
                )
                touched = [(cave.address, bytes(cave_bytes), "cave"), (address, bytes(original), "entry")]
                if not self._validate_mobility_record(binary, record, touched, "Mach-O AArch64"):
                    return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
                return {"blocks_moved": 1, "sections_created": 0, "avg_block_size": size}
        return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}

    def _apply_elf_arm64(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any]:  # noqa: PLR0912
        """Move one terminal register-only block inside a narrowly validated ELF .text."""
        # shortcut: static ET_EXEC only; no dynamic loader, relocations, unwind records, or layout repair.
        text = self._elf_arm64_text_range_if_safe(binary)
        if text is None:
            logger.warning("Skipping ELF AArch64 code mobility for unsupported or ambiguous ELF layout")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        text_start = text["vaddr"]
        text_end = text_start + text["size"]
        symbol_ranges = text.get("reserved_ranges")
        strong_reserved_ranges = text.get("strong_reserved_ranges")
        if not isinstance(symbol_ranges, list) or not isinstance(strong_reserved_ranges, list):
            logger.warning("Skipping ELF AArch64 code mobility because symbol metadata is unavailable")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        function_ranges = _function_ranges_if_safe(
            binary,
            functions,
            text_start,
            text_end,
            _ARM64_INSTRUCTION_SIZE_BYTES,
            strong_reserved_ranges,
            _ARM64_MAX_BLOCK_SIZE_BYTES,
        )
        if function_ranges is None:
            logger.warning("Skipping ELF AArch64 code mobility because cave reservation metadata is unavailable")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        caves = self._arm64_zero_caves(binary, text, [*symbol_ranges, *function_ranges])
        candidates = [
            block
            for function in functions
            if MINIMUM_FUNCTION_SIZE <= int(function.get("size", 0)) <= _ARM64_MAX_BLOCK_SIZE_BYTES
            for block in self._get_basic_blocks(binary, int(function.get("addr", 0)))
            if self._can_move_block(block)[0]
        ]
        for block in candidates:
            address = block.get("addr")
            size = block.get("size")
            if not isinstance(address, int) or not isinstance(size, int):
                continue
            instructions = self._arm64_block_instructions(binary, block, text_start, text_end)
            if (
                instructions is None
                or self._arm64_has_incoming_xrefs(binary, address, size, include_entry=False) is not False
                or not random.chance(self.probability)
            ):
                continue
            original = binary.read_bytes(address, size)
            if len(original) != size:
                continue
            for cave in caves:
                if (
                    cave.size < size
                    or not text_start <= cave.address < cave.address + size <= text_end
                    or (address < cave.address + size and cave.address < address + size)
                    or self._arm64_has_incoming_xrefs(binary, cave.address, size, include_entry=True) is not False
                ):
                    continue
                cave_bytes = binary.read_bytes(cave.address, size)
                if cave_bytes != bytes(size):
                    continue
                branch = self._arm64_branch(address, cave.address)
                if branch is None:
                    continue
                trampoline = branch + _ARM64_NOP * (size // _ARM64_INSTRUCTION_SIZE_BYTES - 1)
                structural_baseline = {}
                if self._validation_manager is not None:
                    structural_baseline = self._validation_manager.capture_structural_baseline(binary, address)
                if not self._write_mobility_transaction(
                    binary,
                    [
                        (cave.address, original, cave_bytes, "cave"),
                        (address, trampoline, original, "entry"),
                    ],
                ):
                    continue
                disasm_text = "; ".join(str(instruction.get("disasm", "")) for instruction in instructions)
                record = self._record_mutation(
                    function_address=address,
                    start_address=address,
                    end_address=address + size - 1,
                    original_bytes=original,
                    mutated_bytes=trampoline,
                    original_disasm=disasm_text,
                    mutated_disasm=f"b 0x{cave.address:x} (relocated terminal block)",
                    mutation_kind="code_mobility",
                    metadata={
                        "cave_address": cave.address,
                        "architecture_mode": "AArch64",
                        "structural_baseline": structural_baseline,
                    },
                )
                touched = [
                    (cave.address, bytes(cave_bytes), "cave"),
                    (address, bytes(original), "entry"),
                ]
                if not self._validate_elf_arm64_relocation(binary, record, touched):
                    return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
                return {"blocks_moved": 1, "sections_created": 0, "avg_block_size": size}
        return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}

    def _validate_elf_arm64_relocation(
        self,
        binary: Any,
        record: Any,
        touched: list[tuple[int, bytes, str]],
    ) -> bool:
        """Validate the ELF AArch64 relocation and roll back both write sites on failure."""
        if self._validation_manager is None:
            return True
        try:
            outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
        except Exception:
            try:
                self._restore_mobility_writes(binary, touched)
            finally:
                self._records.pop()
            raise
        if outcome.passed:
            return True
        try:
            self._restore_mobility_writes(binary, touched)
        finally:
            self._records.pop()
        if self._rollback_policy == "fail-fast":
            raise RuntimeError("Mutation-level validation failed")
        logger.debug("Validation rejected ELF AArch64 code-mobility block at 0x%x", touched[-1][0])
        return False

    def _apply_elf_arm32(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any]:  # noqa: PLR0912
        """Move one terminal register-only A32 block within a validated ELF32 .text."""
        # shortcut: static ET_EXEC only; reject relocations, unwind records, and dynamic loading.
        text = self._elf_arm32_text_range_if_safe(binary)
        if text is None:
            logger.warning("Skipping ELF ARM code mobility for unsupported or ambiguous ELF layout")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        text_start, text_end = text["vaddr"], text["vaddr"] + text["size"]
        symbol_ranges = text.get("reserved_ranges")
        strong_reserved_ranges = text.get("strong_reserved_ranges")
        if not isinstance(symbol_ranges, list) or not isinstance(strong_reserved_ranges, list):
            logger.warning("Skipping ELF ARM code mobility because symbol metadata is unavailable")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        function_ranges = _function_ranges_if_safe(
            binary,
            functions,
            text_start,
            text_end,
            _ARM32_INSTRUCTION_SIZE_BYTES,
            strong_reserved_ranges,
            _ARM32_MAX_BLOCK_SIZE_BYTES,
        )
        if function_ranges is None:
            logger.warning("Skipping ELF ARM code mobility because cave reservation metadata is unavailable")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        caves = self._arm32_zero_caves(binary, text, [*symbol_ranges, *function_ranges])
        candidates = [
            block
            for function in functions
            if MINIMUM_FUNCTION_SIZE <= int(function.get("size", 0)) <= _ARM32_MAX_BLOCK_SIZE_BYTES
            for block in self._get_basic_blocks(binary, int(function.get("addr", 0)))
            if self._can_move_block(block)[0]
        ]
        for block in candidates:
            address, size = block.get("addr"), block.get("size")
            if not isinstance(address, int) or not isinstance(size, int):
                continue
            instructions = self._arm32_block_instructions(binary, block, text_start, text_end)
            if (
                instructions is None
                or self._arm32_has_incoming_xrefs(binary, address, size, include_entry=False) is not False
                or not random.chance(self.probability)
            ):
                continue
            original = binary.read_bytes(address, size)
            if len(original) != size:
                continue
            for cave in caves:
                if (
                    cave.size < size
                    or not text_start <= cave.address < cave.address + size <= text_end
                    or (address < cave.address + size and cave.address < address + size)
                    or self._arm32_has_incoming_xrefs(binary, cave.address, size, include_entry=True) is not False
                ):
                    continue
                cave_bytes = binary.read_bytes(cave.address, size)
                if cave_bytes != bytes(size):
                    continue
                branch = self._arm32_branch(address, cave.address)
                if branch is None:
                    continue
                trampoline = branch + _ARM32_NOP * (size // _ARM32_INSTRUCTION_SIZE_BYTES - 1)
                structural_baseline: dict[str, Any] = {}
                if self._validation_manager is not None:
                    structural_baseline = self._validation_manager.capture_structural_baseline(binary, address)
                if not self._write_mobility_transaction(
                    binary,
                    [
                        (cave.address, original, cave_bytes, "cave"),
                        (address, trampoline, original, "entry"),
                    ],
                ):
                    continue
                disasm_text = "; ".join(str(instruction.get("disasm", "")) for instruction in instructions)
                record = self._record_mutation(
                    function_address=address,
                    start_address=address,
                    end_address=address + size - 1,
                    original_bytes=original,
                    mutated_bytes=trampoline,
                    original_disasm=disasm_text,
                    mutated_disasm=f"b 0x{cave.address:x} (relocated terminal A32 block)",
                    mutation_kind="code_mobility",
                    metadata={
                        "cave_address": cave.address,
                        "architecture_mode": "A32",
                        "structural_baseline": structural_baseline,
                    },
                )
                touched = [(cave.address, bytes(cave_bytes), "cave"), (address, bytes(original), "entry")]
                if not self._validate_mobility_record(binary, record, touched, "Mach-O ARM32"):
                    return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
                return {"blocks_moved": 1, "sections_created": 0, "avg_block_size": size}
        return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}

    @staticmethod
    def _arm32_branch(source: int, target: int) -> bytes | None:
        """Encode an unconditional A32 B, whose architectural PC is source + 8."""
        delta = target - (source + 8)
        if delta % _ARM32_INSTRUCTION_SIZE_BYTES:
            return None
        immediate = delta // _ARM32_INSTRUCTION_SIZE_BYTES
        if not _ARM32_BRANCH_IMMEDIATE_MIN <= immediate <= _ARM32_BRANCH_IMMEDIATE_MAX:
            return None
        return (0xEA000000 | (immediate & 0x00FFFFFF)).to_bytes(_ARM32_INSTRUCTION_SIZE_BYTES, "little")

    @staticmethod
    def _arm32_block_instructions(
        binary: Any, block: dict[str, Any], text_start: int, text_end: int
    ) -> list[dict[str, Any]] | None:
        address = block.get("addr")
        size = block.get("size")
        if (
            not isinstance(address, int)
            or not isinstance(size, int)
            or size < _ARM32_INSTRUCTION_SIZE_BYTES
            or size > _ARM32_MAX_BLOCK_SIZE_BYTES
            or size % _ARM32_INSTRUCTION_SIZE_BYTES
            or address % _ARM32_INSTRUCTION_SIZE_BYTES
            or not text_start <= address < address + size <= text_end
        ):
            return None
        try:
            disassembly = binary.get_function_disasm(address) or []
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        instructions = [
            instruction
            for instruction in disassembly
            if isinstance(instruction.get("offset", instruction.get("addr")), int)
            and address <= instruction.get("offset", instruction.get("addr")) < address + size
        ]
        if not instructions:
            return None
        cursor = address
        for index, instruction in enumerate(instructions):
            instruction_address = instruction.get("offset", instruction.get("addr"))
            disasm_text = str(instruction.get("disasm", "")).lower()
            parts = disasm_text.split(maxsplit=1)
            mnemonic = parts[0] if parts else ""
            operands = parts[1] if len(parts) > 1 else ""
            registers = {token.strip("!,{}[]") for token in operands.replace(",", " ").split()}
            is_return = index == len(instructions) - 1 and disasm_text == "bx lr"
            if (
                instruction_address != cursor
                or instruction.get("size") != _ARM32_INSTRUCTION_SIZE_BYTES
                or instruction.get("reloc") is not False
                or (mnemonic not in _ARM32_RELOCATABLE_MNEMONICS and not is_return)
                or "[" in disasm_text
                or "pc" in registers
            ):
                return None
            cursor += _ARM32_INSTRUCTION_SIZE_BYTES
        if cursor != address + size or str(instructions[-1].get("disasm", "")).lower() != "bx lr":
            return None
        return instructions

    @staticmethod
    def _arm32_has_incoming_xrefs(binary: Any, address: int, size: int, *, include_entry: bool) -> bool | None:
        start = address if include_entry else address + _ARM32_INSTRUCTION_SIZE_BYTES
        try:
            for target in range(start, address + size, _ARM32_INSTRUCTION_SIZE_BYTES):
                xrefs = binary.r2.cmdj(f"axtj @ 0x{target:x}")
                if not isinstance(xrefs, list):
                    return None
                if xrefs:
                    return True
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        return False

    @staticmethod
    def _arm32_zero_caves(
        binary: Any,
        text: dict[str, Any],
        reserved_ranges: tuple[tuple[int, int], ...] | list[tuple[int, int]] = (),
    ) -> list[CodeCave]:
        """Find file-backed, aligned zero words in executable text, excluding reserved code ranges."""
        start = text.get("vaddr")
        raw_size = text.get("size")
        virtual_size = text.get("vsize", raw_size)
        if not isinstance(start, int) or not isinstance(raw_size, int) or not isinstance(virtual_size, int):
            return []
        size = min(raw_size, virtual_size)
        if start % _ARM32_INSTRUCTION_SIZE_BYTES or size < _ARM32_INSTRUCTION_SIZE_BYTES:
            return []
        try:
            data = binary.read_bytes(start, size)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return []
        if len(data) != size:
            return []

        caves: list[CodeCave] = []
        run_start: int | None = None
        for offset in range(0, size, _ARM32_INSTRUCTION_SIZE_BYTES):
            word = data[offset : offset + _ARM32_INSTRUCTION_SIZE_BYTES]
            address = start + offset
            reserved = any(
                address < end and start_range < address + _ARM32_INSTRUCTION_SIZE_BYTES
                for start_range, end in reserved_ranges
            )
            if word == bytes(_ARM32_INSTRUCTION_SIZE_BYTES) and not reserved:
                if run_start is None:
                    run_start = offset
            elif run_start is not None:
                caves.append(CodeCave(start + run_start, offset - run_start, "__text", True))
                run_start = None
        if run_start is not None:
            caves.append(CodeCave(start + run_start, size - run_start, "__text", True))
        return caves

    def _apply_macho_arm32_object(  # noqa: PLR0912
        self, binary: Any, functions: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Move one terminal register-only A32 block into a zero cave in Mach-O __text."""
        # shortcut: MH_OBJECT terminal blocks and zero caves only; relocation and unwind repair are unsupported.
        try:
            sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        text = next(
            (
                section
                for section in sections
                if str(section.get("name", "")).endswith("__text") and "x" in str(section.get("perm", "")).lower()
            ),
            None,
        )
        if text is None or any(
            str(section.get("name", "")).lower().endswith(("__eh_frame", "__compact_unwind", "__unwind_info"))
            and int(section.get("size", 0)) > 0
            for section in sections
        ):
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        text_start = int(text["vaddr"])
        text_end = text_start + min(int(text.get("size", 0)), int(text.get("vsize") or text.get("size", 0)))
        caves = self._arm32_zero_caves(binary, text)
        candidates = [
            block
            for function in functions
            if MINIMUM_FUNCTION_SIZE <= int(function.get("size", 0)) <= _ARM32_MAX_BLOCK_SIZE_BYTES
            for block in self._get_basic_blocks(binary, int(function.get("addr", 0)))
            if self._can_move_block(block)[0] and random.chance(self.probability)
        ]
        for block in candidates:
            address = int(block["addr"])
            size = int(block["size"])
            instructions = self._arm32_block_instructions(binary, block, text_start, text_end)
            if (
                instructions is None
                or self._arm32_has_incoming_xrefs(binary, address, size, include_entry=False) is not False
            ):
                continue
            original = binary.read_bytes(address, size)
            if len(original) != size:
                continue
            for cave in caves:
                if cave.size < size or not text_start <= cave.address < cave.address + size <= text_end:
                    continue
                if self._arm32_has_incoming_xrefs(binary, cave.address, size, include_entry=True) is not False:
                    continue
                cave_bytes = binary.read_bytes(cave.address, size)
                if cave_bytes != bytes(size):
                    continue
                branch = self._arm32_branch(address, cave.address)
                if branch is None:
                    continue
                trampoline = branch + _ARM32_NOP * (size // _ARM32_INSTRUCTION_SIZE_BYTES - 1)
                structural_baseline: dict[str, Any] = {}
                if self._validation_manager is not None:
                    structural_baseline = self._validation_manager.capture_structural_baseline(binary, address)
                if not self._write_mobility_transaction(
                    binary,
                    [
                        (cave.address, original, cave_bytes, "cave"),
                        (address, trampoline, original, "entry"),
                    ],
                ):
                    continue
                disasm_text = "; ".join(str(instruction.get("disasm", "")) for instruction in instructions)
                record = self._record_mutation(
                    function_address=address,
                    start_address=address,
                    end_address=address + size - 1,
                    original_bytes=original,
                    mutated_bytes=trampoline,
                    original_disasm=disasm_text,
                    mutated_disasm=f"b 0x{cave.address:x} (relocated terminal A32 block)",
                    mutation_kind="code_mobility",
                    metadata={
                        "cave_address": cave.address,
                        "architecture_mode": "A32",
                        "structural_baseline": structural_baseline,
                    },
                )
                touched = [(cave.address, bytes(cave_bytes), "cave"), (address, bytes(original), "entry")]
                if not self._validate_mobility_record(binary, record, touched, "Mach-O ARM32"):
                    return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
                return {"blocks_moved": 1, "sections_created": 0, "avg_block_size": size}
        return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}

    def _validate_pe_arm64_relocation(
        self,
        binary: Any,
        record: Any,
        touched: list[tuple[int, bytes, str]],
    ) -> bool:
        """Validate one PE ARM64 relocation and roll back both sites on failure."""
        if self._validation_manager is None:
            return True
        try:
            outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
        except Exception:
            try:
                self._restore_mobility_writes(binary, touched)
            finally:
                self._records.pop()
            raise
        if outcome.passed:
            return True
        try:
            self._restore_mobility_writes(binary, touched)
        finally:
            self._records.pop()
        if self._rollback_policy == "fail-fast":
            raise RuntimeError("Mutation-level validation failed")
        logger.debug("Validation rejected PE ARM64 code-mobility block at 0x%x", touched[-1][0])
        return False

    def _pe_arm64_mobility_candidates(self, binary: Any, functions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            block
            for function in functions
            if MINIMUM_FUNCTION_SIZE <= int(function.get("size", 0)) <= _ARM64_MAX_BLOCK_SIZE_BYTES
            for block in self._get_basic_blocks(binary, int(function.get("addr", 0)))
            if self._can_move_block(block)[0] and random.chance(self.probability)
        ]

    def _try_move_pe_arm64_block(
        self,
        binary: Any,
        block: dict[str, Any],
        caves: list[CodeCave],
        text_start: int,
        text_end: int,
    ) -> int | None:
        address = int(block["addr"])
        size = int(block["size"])
        instructions = self._arm64_block_instructions(binary, block, text_start, text_end)
        if (
            instructions is None
            or self._arm64_has_incoming_xrefs(binary, address, size, include_entry=False) is not False
        ):
            return None
        original = binary.read_bytes(address, size)
        if len(original) != size:
            return None
        for cave in caves:
            if cave.size < size or not text_start <= cave.address < cave.address + size <= text_end:
                continue
            if self._arm64_has_incoming_xrefs(binary, cave.address, size, include_entry=True) is not False:
                continue
            cave_bytes = binary.read_bytes(cave.address, size)
            if cave_bytes != bytes(size):
                continue
            branch = self._arm64_branch(address, cave.address)
            if branch is None:
                continue
            trampoline = branch + _ARM64_NOP * (size // _ARM64_INSTRUCTION_SIZE_BYTES - 1)
            structural_baseline = {}
            if self._validation_manager is not None:
                structural_baseline = self._validation_manager.capture_structural_baseline(binary, address)
            if not self._write_mobility_transaction(
                binary,
                [
                    (cave.address, original, cave_bytes, "cave"),
                    (address, trampoline, original, "entry"),
                ],
            ):
                continue
            disasm_text = "; ".join(str(instruction.get("disasm", "")) for instruction in instructions)
            record = self._record_mutation(
                function_address=address,
                start_address=address,
                end_address=address + size - 1,
                original_bytes=original,
                mutated_bytes=trampoline,
                original_disasm=disasm_text,
                mutated_disasm=f"b 0x{cave.address:x} (relocated terminal block)",
                mutation_kind="code_mobility",
                metadata={
                    "cave_address": cave.address,
                    "architecture_mode": "AArch64",
                    "structural_baseline": structural_baseline,
                },
            )
            touched = [
                (cave.address, bytes(cave_bytes), "cave"),
                (address, bytes(original), "entry"),
            ]
            if not self._validate_pe_arm64_relocation(binary, record, touched):
                return None
            return size
        return None

    def _apply_pe_arm64(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any]:
        """Move one relocation-free, register-only return block into zero-filled .text."""
        # shortcut: relocation-free images and terminal blocks only; ARM64 relocation and unwind repair are unsupported.
        if not self._pe_arm64_has_no_relocations(binary):
            logger.warning("Skipping PE ARM64 code mobility for images with relocations or unreadable metadata")
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}

        try:
            sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        text = next(
            (
                section
                for section in sections
                if section.get("name") == ".text" and "x" in str(section.get("perm", "")).lower()
            ),
            None,
        )
        if text is None or any(
            str(section.get("name", "")).lower() in {".pdata", ".xdata"} and int(section.get("size", 0)) > 0
            for section in sections
        ):
            return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}
        text_start = int(text["vaddr"])
        text_end = text_start + min(int(text.get("size", 0)), int(text.get("vsize") or text.get("size", 0)))

        caves = self._arm64_zero_caves(binary, text)
        candidates = self._pe_arm64_mobility_candidates(binary, functions)
        for block in candidates:
            moved_size = self._try_move_pe_arm64_block(binary, block, caves, text_start, text_end)
            if moved_size is not None:
                return {"blocks_moved": 1, "sections_created": 0, "avg_block_size": moved_size}
        return {"blocks_moved": 0, "sections_created": 0, "avg_block_size": 0}


__all__ = [
    "CodeMobilityPass",
    "MobileBlock",
    "MobilityPlan",
    "calculate_section_offsets",
    "estimate_size_with_jumps",
]
