"""
Function Outlining - Split functions into distributed chunks.

Breaks function continuity by splitting basic blocks and
distributing them across different sections of the binary,
making analysis harder by obscuring control flow.

Example transformation:

    Original (contiguous in .text):
        func_A:
            mov eax, 1      ; block 1
            add eax, 2
            jmp block_2

            ret             ; block 3

        func_B:
            mov ebx, 3      ; block 4
            ...

    Outlined (distributed):
        .text:
            jmp chunk_A1    ; func A starts with jump

        .text_outlined:
        chunk_A1:
            mov eax, 1      ; out of order
            add eax, 2
            jmp chunk_A2

        .text:
        chunk_A2:
            ret             ; different location

        .text_outlined:
        chunk_B1:
            mov ebx, 3      ; interleaved

Benefits:
    - Breaks linear analysis assumptions
    - Obscures function boundaries
    - Makes disassembly harder
    - Increases complexity of CFG reconstruction

Implementation uses CaveFinder to locate executable code caves,
relocates non-entry chunks with trampoline jumps at original sites.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, cast

import r2morph.core.randomness as random
from r2morph.analysis.exception_reader import ExceptionInfoReader
from r2morph.core.constants import MINIMUM_FUNCTION_SIZE
from r2morph.mutations.base import MutationPass, MutationRecord, MutationRollbackError
from r2morph.mutations.relocation_safety import instructions_are_relocatable
from r2morph.platform.elf_handler import ELFHandler
from r2morph.platform.elf_structs import (
    PT_DYNAMIC,
    PT_GNU_EH_FRAME,
    PT_INTERP,
    PT_LOAD,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHF_WRITE,
    SHT_DYNAMIC,
    SHT_DYNSYM,
    SHT_PROGBITS,
    SHT_REL,
    SHT_RELA,
)
from r2morph.platform.macho_handler import LIEF_AVAILABLE as MACHO_LIEF_AVAILABLE
from r2morph.platform.macho_handler import MachOHandler
from r2morph.platform.pe_handler import LIEF_AVAILABLE, PEHandler
from r2morph.relocations.cave_finder import CaveFinder, CodeCave

logger = logging.getLogger(__name__)

_MIN_OUTLINE_BLOCKS = 2
_RELATIVE_JUMP_SIZE_BYTES = 5
_MAX_OUTLINE_XREF_SCAN_BYTES = 64
_SIGNED_32_MIN = -(1 << 31)
_SIGNED_32_MAX = (1 << 31) - 1
_PE_ARM64_MACHINE = 0xAA64
_PE_ARM64_BITS = 64
_PE_RELOCS_STRIPPED = 0x2000
_PE_ARMNT_MACHINE = 0x1C4
_PE_ARMNT_BITS = 16
_PE_ARMNT_INSTRUCTION_SIZE = 2
_PE_ARMNT_BRANCH_LIMIT = 1 << 11
_PE_ARMNT_MOVS_IMMEDIATE_MASK = 0xF800
_PE_ARMNT_MOVS_IMMEDIATE_OPCODE = 0x2000
_PE_ARM64_INSTRUCTION_SIZE = 4
_PE_ARM64_BRANCH_LIMIT = 1 << 27
_PE_ARM64_REGISTER_MNEMONICS = frozenset(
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
        "sub",
        "subs",
        "tst",
    }
)
_PE_ARM64_NOP = bytes.fromhex("1f2003d5")
_PE_ARM64_UNWIND_SECTIONS = frozenset({".pdata", ".xdata"})
_ELF_ET_EXEC = 2
_ELF_X86_64_BITS = 64
_ELF_EM_AARCH64 = 183
_ELF_EM_ARM = 40
_ELF_ARM32_BITS = 32
_ELF_ARM32_INSTRUCTION_SIZE = 4
_ELF_ARM32_MIN_FUNCTION_SIZE = 8
_ELF_ARM32_MAX_FUNCTION_SIZE = 256
_ELF_PF_X = 1
_ELF_PF_W = 2
_ELF_PAGE_SIZE = 0x1000
_MACHO_ARM32_CPU_TYPE = 12
_MACHO_ARM32_BITS = 32
_MACHO_ARM32_INSTRUCTION_SIZE = 4
_MACHO_ARM32_MIN_BLOCK_SIZE = 8
_MACHO_ARM32_MAX_BLOCK_SIZE = 256
_MACHO_ARM32_BRANCH_MIN = -(1 << 23)
_MACHO_ARM32_BRANCH_MAX = (1 << 23) - 1
_MACHO_ARM32_REGISTER_MNEMONICS = frozenset(
    {"add", "adds", "and", "ands", "cmp", "eor", "mov", "movs", "mvn", "orr", "sub", "subs", "tst", "bx"}
)
_MACHO_ARM32_NOP = bytes.fromhex("00f020e3")
_MACHO_ARM64_CPU_TYPE = 0x0100000C
_MACHO_OBJECT_FILE_TYPE = 1
_UNWIND_SECTION_NAMES = frozenset(
    {
        ".ARM.exidx",
        ".ARM.extab",
        ".eh_frame",
        ".gcc_except_table",
        ".pdata",
        ".xdata",
        "__compact_unwind",
        "__eh_frame",
        "__unwind_info",
    }
)


def _read_unwind_frames(binary: Any) -> tuple[dict[int, Any] | None, str | None]:
    """Read unwind metadata when the binary adapter exposes it."""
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
        logger.debug("Failed to read unwind metadata before outlining: %s", exc)
        return None, "failed to read unwind metadata"


def _function_overlaps_unwind_frame(function: dict[str, Any], frames: dict[int, Any]) -> bool:
    """Return whether a function range overlaps a parsed unwind frame."""
    address = function.get("addr")
    size = function.get("size")
    if not isinstance(address, int):
        return False
    function_end = address + max(size, 1) if isinstance(size, int) else address + 1
    return any(frame.function_start < function_end and address < frame.function_end for frame in frames.values())


def _read_pe_relocation_ranges(binary: Any) -> list[tuple[int, int]] | None:
    """Protect loader fixup fields, which cannot be moved without repairing the relocation table."""
    try:
        if not hasattr(binary, "get_arch_info") or binary.get_arch_info().get("format") not in {
            "PE",
            "PE32",
            "PE64",
            "PE32+",
        }:
            return []
        image = PEHandler(binary.path)._parse_lief()
        if image is None:
            return None
        base = (binary.r2.cmdj("ij") or {}).get("bin", {}).get("baddr")
        if not isinstance(base, int) or base < 0:
            return None
        sections = {(section.get("paddr"), section.get("vaddr")) for section in binary.get_sections()}
        if not image.sections or any(
            (int(section.offset), base + int(section.virtual_address)) not in sections for section in image.sections
        ):
            return None
        return [
            (base + int(entry.address), base + int(entry.address) + (int(entry.size) + 7) // 8)
            for block in image.relocations
            for entry in block.entries
            if entry.size
        ]
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError, OverflowError) as error:
        logger.debug("Failed to read PE relocation metadata before outlining: %s", error)
        return None


@dataclass
class OutlinedChunk:
    """A chunk of outlined code."""

    chunk_id: int
    original_address: int
    instructions: list[dict[str, Any]]
    jump_target: int | None = None
    fallthrough_target: int | None = None
    section: str = ""
    branch_targets: tuple[int, ...] = ()

    def to_asm(self) -> str:
        """Convert chunk to assembly string."""
        lines = [f"chunk_{self.chunk_id:04x}:"]
        for insn in self.instructions:
            disasm = insn.get("disasm", insn.get("opcode", ""))
            lines.append(f"    {disasm}")
        if self.jump_target:
            lines.append(f"    jmp chunk_{self.jump_target:04x}")
        return "\n".join(lines)


@dataclass
class OutlinedFunction:
    """A function that has been outlined."""

    original_address: int
    original_name: str
    chunks: list[OutlinedChunk] = field(default_factory=list)
    entry_chunk: int = 0

    def add_chunk(self, chunk: OutlinedChunk) -> None:
        """Add a chunk to the function."""
        self.chunks.append(chunk)

    def get_chunk_order(self) -> list[int]:
        """Get chunk execution order for reconstruction."""
        order = []
        visited: set[int] = set()
        current: int | None = self.entry_chunk

        while current is not None and current not in visited:
            visited.add(current)
            order.append(current)

            chunk = next((c for c in self.chunks if c.chunk_id == current), None)
            if chunk:
                current = chunk.jump_target if chunk.jump_target else chunk.fallthrough_target
            else:
                break

        return order


class FunctionOutliningPass(MutationPass):
    """
    Mutation pass that outlines functions into distributed chunks.

    Splits functions into smaller chunks and distributes them across
    different sections, breaking continuity and complicating analysis.

    Config options:
        - probability: Probability of outlining each function (default: 0.3)
        - max_functions: Maximum functions to outline (default: 10)
        - min_chunks: Minimum chunks per function (default: 2)
        - max_chunks: Maximum chunks per function (default: 8)
        - section_name: Name for new section (default: ".outlined")
        - interleave_functions: Whether to interleave chunks from different functions (default: True)
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name="FunctionOutlining", config=config)
        self.probability = self.config.get("probability", 0.3)
        self.max_functions = self.config.get("max_functions", 10)
        self.min_chunks = self.config.get("min_chunks", 2)
        self.max_chunks = self.config.get("max_chunks", 8)
        self.section_name = self.config.get("section_name", ".outlined")
        self.interleave_functions = self.config.get("interleave_functions", True)
        self._relocated_ranges: list[tuple[int, int]] = []
        self.set_support(
            formats=("ELF", "Mach-O", "PE"),
            architectures=("x86_64", "x86", "arm64", "arm"),
            validators=("structural",),
            stability="stable",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("ELF", "arm64"),
                ("ELF", "arm"),
                ("PE", "x86"),
                ("PE", "x86_64"),
                ("PE", "arm64"),
                ("PE", "arm"),
                ("Mach-O", "x86"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "arm64"),
                ("Mach-O", "arm"),
            ),
            notes=(
                "splits functions into distributed chunks",
                "creates new section for outlined code",
                "can interleave chunks from different functions",
                "Mach-O i386 evidence is limited to object-level emulation.",
                "PE ARM64 evidence is limited to relocation-free images without unwind metadata.",
                "PE ARMNT evidence is limited to relocation-free images with Thumb MOVS-immediate blocks "
                "and nearby caves.",
                "Mach-O ARM64 evidence is limited to relocation-free MH_OBJECT sections without unwind metadata.",
                "Mach-O ARM32 evidence is limited to relocation-free A32 MH_OBJECT leaf functions "
                "and unreferenced __text caves.",
                "ELF AArch64 evidence is limited to static ET_EXEC files with relocation-free .text and "
                "unreferenced zero caves.",
                "ELF ARM32 evidence is limited to static ET_EXEC A32 register-only leaf functions and "
                "unreferenced zero caves.",
            ),
        )

    def _get_basic_blocks(self, binary: Any, func_addr: int) -> list[dict[str, Any]]:
        """Get basic blocks for a function."""
        try:
            blocks = binary.get_basic_blocks(func_addr)
            return list(blocks)
        except Exception as e:
            logger.debug(f"Failed to get blocks at 0x{func_addr:x}: {e}")
            return []

    def _can_outline(self, blocks: list[dict[str, Any]]) -> tuple[bool, str]:
        """Check if function can be outlined."""
        if len(blocks) < _MIN_OUTLINE_BLOCKS:
            return False, "insufficient blocks"

        for block in blocks:
            size = block.get("size", 0)
            if size < 1:
                return False, "block too small"

        return True, ""

    def _split_into_chunks(
        self, blocks: list[dict[str, Any]], binary: Any, min_chunks: int, max_chunks: int
    ) -> list[OutlinedChunk]:
        """Split blocks into chunks for outlining."""
        if len(blocks) < min_chunks:
            min_chunks = 1
            max_chunks = len(blocks)

        num_chunks = random.randint(min_chunks, min(max_chunks, len(blocks)))
        chunk_size = max(1, len(blocks) // num_chunks)

        chunks = []
        chunk_id = random.randint(0x1000, 0xFFFF)
        current_idx = 0
        branch_targets = tuple(
            sorted(
                {
                    target
                    for block in blocks
                    for target in (block.get("jump"), block.get("fail"))
                    if isinstance(target, int)
                }
            )
        )

        for i in range(num_chunks):
            end_idx = min(current_idx + chunk_size, len(blocks))
            if i == num_chunks - 1:
                end_idx = len(blocks)

            chunk_blocks = blocks[current_idx:end_idx]
            if not chunk_blocks:
                continue

            start_addr = chunk_blocks[0].get("addr", 0)
            instructions: list[dict[str, Any]] = []
            disasm_ok = True

            for block in chunk_blocks:
                try:
                    instruction_count = block.get("ninstr", block.get("size", 0))
                    insns = binary.r2.cmdj(f"pdj {instruction_count} @ {block.get('addr', 0)}") or []
                except (ValueError, OSError, RuntimeError) as exc:
                    logger.warning(
                        "Disassembly failed for block at 0x%x while outlining; "
                        "skipping this chunk to avoid emitting truncated code: %s",
                        block.get("addr", 0),
                        exc,
                    )
                    disasm_ok = False
                    break
                instructions.extend(insns)

            # Advance the cursor regardless so chunk boundaries stay
            # consistent even when a chunk is skipped.
            current_idx = end_idx

            if not disasm_ok:
                # Emitting a chunk whose body is missing instructions would
                # corrupt control flow in the rewritten binary. Skip it.
                chunk_id += 1
                continue

            jump_target = None
            fallthrough_target = None

            if chunk_blocks:
                last_block = chunk_blocks[-1]
                jump_target = last_block.get("jump", None)
                fail = last_block.get("fail", None)

                if fail:
                    fallthrough_target = fail

            chunk = OutlinedChunk(
                chunk_id=chunk_id,
                original_address=start_addr,
                instructions=instructions,
                jump_target=jump_target,
                fallthrough_target=fallthrough_target,
                branch_targets=branch_targets,
            )
            chunks.append(chunk)

            chunk_id += 1

        return chunks

    @staticmethod
    def _chunk_bytes(binary: Any, chunk: OutlinedChunk) -> tuple[int, int, str, bytes] | None:
        if not chunk.instructions:
            return None
        relocatable_instructions: list[dict[str, Any]] = []
        next_address: int | None = None
        for instruction in chunk.instructions:
            mnemonic = str(instruction.get("disasm", instruction.get("opcode", ""))).split(maxsplit=1)[0]
            if mnemonic.lower().startswith("ret") or not instructions_are_relocatable([instruction]):
                break
            address = instruction.get("offset")
            if not isinstance(address, int):
                address = instruction.get("addr")
            size = instruction.get("size")
            if not isinstance(address, int) or not isinstance(size, int) or size < 1:
                break
            if next_address is not None and address != next_address:
                break
            relocatable_instructions.append(instruction)
            next_address = address + size
        if not relocatable_instructions:
            return None
        first_address = relocatable_instructions[0].get("offset")
        if not isinstance(first_address, int):
            first_address = relocatable_instructions[0].get("addr", chunk.original_address)
        last_instruction = relocatable_instructions[-1]
        last_address = last_instruction.get("offset")
        if not isinstance(last_address, int):
            last_address = last_instruction.get("addr", first_address)
        first_address = int(first_address)
        last_address = int(last_address)
        chunk_size = last_address + int(last_instruction.get("size", 1)) - first_address
        disasm = "; ".join(str(instruction.get("disasm", "")) for instruction in relocatable_instructions[:3])
        if chunk_size < _RELATIVE_JUMP_SIZE_BYTES:
            return None
        original_bytes = binary.read_bytes(first_address, chunk_size)
        if not original_bytes or len(original_bytes) < _RELATIVE_JUMP_SIZE_BYTES:
            return None
        return first_address, chunk_size, disasm, bytes(original_bytes)

    @staticmethod
    def _allocate_cave(caves: list[CodeCave], cave_index: int, size: int) -> tuple[int | None, int]:
        while cave_index < len(caves):
            cave = caves[cave_index]
            if cave.size >= size:
                caves[cave_index] = CodeCave(
                    address=cave.address + size,
                    size=cave.size - size,
                    section=cave.section,
                    is_executable=cave.is_executable,
                )
                return cave.address, cave_index
            cave_index += 1
        return None, cave_index

    @staticmethod
    def _relative_jump(target: int, next_instruction: int) -> bytes | None:
        offset = target - next_instruction
        if not _SIGNED_32_MIN <= offset <= _SIGNED_32_MAX:
            return None
        return b"\xe9" + offset.to_bytes(4, "little", signed=True)

    @staticmethod
    def _restore_relocation_writes(binary: Any, touched: list[tuple[int, bytes, str]]) -> None:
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
                failures.append(OSError(f"function outlining {label} rollback failed at 0x{address:x}"))

        if failures:
            rollback_error = MutationRollbackError(
                "Function outlining rollback could not verify all modified bytes "
                "(rollback failed); binary must not be saved"
            )
            raise rollback_error from failures[0]

    @classmethod
    def _write_relocation_transaction(
        cls,
        binary: Any,
        writes: list[tuple[int, bytes, bytes, str]],
    ) -> bool:
        """Apply writes atomically from the caller's perspective, verifying preimages and results."""
        touched: list[tuple[int, bytes, str]] = []
        try:
            # Validate every snapshot before the first write. This also catches a changed image
            # between the caller's planning read and the actual relocation transaction.
            for address, payload, original, _label in writes:
                if not payload or len(payload) != len(original):
                    return False
                if binary.read_bytes(address, len(original)) != original:
                    return False
            for address, payload, original, label in writes:
                touched.append((address, original, label))
                if not binary.write_bytes(address, payload) or binary.read_bytes(address, len(payload)) != payload:
                    cls._restore_relocation_writes(binary, touched)
                    return False
        except MutationRollbackError:
            raise
        except Exception:
            cls._restore_relocation_writes(binary, touched)
            raise
        return True

    @classmethod
    def _write_architecture_transaction(
        cls,
        binary: Any,
        writes: list[tuple[int, bytes, bytes, str]],
    ) -> bool:
        """Share verified write/rollback semantics with the bounded architecture paths."""
        return cls._write_relocation_transaction(binary, writes)

    def _validate_relocation(
        self,
        binary: Any,
        record: MutationRecord,
        touched: list[tuple[int, bytes, str]],
    ) -> bool:
        """Validate an outlined chunk, restoring both write sites if rejected."""
        if self._validation_manager is None:
            return True
        try:
            outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
        except Exception:
            try:
                self._restore_relocation_writes(binary, touched)
            finally:
                self._records.pop()
            raise
        if outcome.passed:
            return True
        try:
            self._restore_relocation_writes(binary, touched)
        finally:
            self._records.pop()
        if self._rollback_policy == "fail-fast":
            raise RuntimeError("Mutation-level validation failed")
        logger.debug("Validation rejected outlined chunk at 0x%x", touched[-1][0])
        return False

    @staticmethod
    def _interior_references_absent(binary: Any, address: int, size: int) -> bool:
        """Require complete xref metadata for every byte that the trampoline overwrites."""
        if size <= 1 or size > _MAX_OUTLINE_XREF_SCAN_BYTES:
            return False
        command_json = getattr(getattr(binary, "r2", None), "cmdj", None)
        if not callable(command_json):
            return False
        try:
            for target in range(address + 1, address + size):
                xrefs = command_json(f"axtj @ 0x{target:x}")
                if not isinstance(xrefs, list) or xrefs:
                    return False
        except (AttributeError, BrokenPipeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return True

    def _relocate_chunk(  # noqa: PLR0911
        self,
        binary: Any,
        function_address: int,
        chunk: OutlinedChunk,
        caves: list[CodeCave],
        cave_index: int,
    ) -> tuple[bool, int]:
        chunk_data = self._chunk_bytes(binary, chunk)
        if chunk_data is None:
            return False, cave_index
        first_address, chunk_size, disasm, original_bytes = chunk_data
        chunk_end = first_address + chunk_size
        has_internal_branch_target = any(first_address < target < chunk_end for target in chunk.branch_targets)
        overlaps_relocated_range = any(
            first_address < existing_end and existing_start < chunk_end
            for existing_start, existing_end in self._relocated_ranges
        )
        if has_internal_branch_target or overlaps_relocated_range:
            logger.debug("Skipping unsafe outlined chunk at 0x%x", first_address)
            return False, cave_index
        if not self._interior_references_absent(binary, first_address, chunk_size):
            logger.debug("Skipping outlined chunk at 0x%x with interior references or unavailable xrefs", first_address)
            return False, cave_index
        needed = chunk_size + _RELATIVE_JUMP_SIZE_BYTES
        cave_address, cave_index = self._allocate_cave(caves, cave_index, needed)
        if cave_address is None:
            return False, cave_index
        cave_bytes = binary.read_bytes(cave_address, needed)
        if len(cave_bytes) != needed or binary.read_bytes(first_address, chunk_size) != original_bytes:
            return False, cave_index
        validation_baseline = {}
        if self._validation_manager is not None:
            validation_baseline = self._validation_manager.capture_structural_baseline(binary, function_address)
        return_jump = self._relative_jump(first_address + chunk_size, cave_address + needed)
        trampoline = self._relative_jump(cave_address, first_address + _RELATIVE_JUMP_SIZE_BYTES)
        if return_jump is None:
            logger.debug(f"Return offset out of range for chunk at 0x{first_address:x}")
        if trampoline is None:
            logger.debug(f"Trampoline offset out of range for chunk at 0x{first_address:x}")
        if return_jump is None or trampoline is None:
            return False, cave_index
        rewritten = trampoline + b"\x90" * (chunk_size - _RELATIVE_JUMP_SIZE_BYTES)
        writes = [
            (cave_address, original_bytes + return_jump, bytes(cave_bytes), "cave"),
            (first_address, rewritten, original_bytes, "entry"),
        ]
        if not self._write_relocation_transaction(binary, writes):
            logger.warning("Function outlining write failed at 0x%x; rolling back relocation", first_address)
            return False, cave_index

        record = self._record_mutation(
            function_address=function_address,
            start_address=first_address,
            end_address=first_address + chunk_size,
            original_bytes=original_bytes,
            mutated_bytes=rewritten,
            original_disasm=disasm,
            mutated_disasm=f"jmp 0x{cave_address:x} (outlined chunk)",
            mutation_kind="function_outlining",
            metadata={"structural_baseline": validation_baseline},
        )
        touched = [
            (cave_address, bytes(cave_bytes), "cave"),
            (first_address, original_bytes, "entry"),
        ]
        if not self._validate_relocation(binary, record, touched):
            return False, cave_index
        self._relocated_ranges.append((first_address, chunk_end))
        return True, cave_index

    def apply(self, binary: Any) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
        """
        Apply function outlining.

        Relocates non-entry chunks of selected functions to code caves,
        replacing the original chunk location with a trampoline jump.
        """
        self._reset_random()
        logger.info("Applying function outlining")

        functions = binary.get_functions()
        preview_result = (
            self._try_apply_elf_arm32(binary, functions)
            or self._try_apply_elf_arm64(binary, functions)
            or self._try_apply_macho_arm32(binary, functions)
            or self._try_apply_macho_arm64(binary, functions)
            or self._try_apply_pe_arm64(binary, functions)
            or self._try_apply_pe_armnt(binary, functions)
        )
        if preview_result is not None:
            return preview_result

        unsupported_elf_result = self._unsupported_elf_x86_64_result(binary)
        if unsupported_elf_result is not None:
            return unsupported_elf_result

        outlined_functions: list[OutlinedFunction] = []
        total_chunks = 0
        total_blocks = 0
        chunks_relocated = 0

        caves = CaveFinder(binary).find_caves()
        cave_idx = 0
        unwind_frames, unwind_error = _read_unwind_frames(binary)
        protected_ranges = _read_pe_relocation_ranges(binary)
        if unwind_error is not None or protected_ranges is None:
            logger.warning("Skipping function outlining: %s", unwind_error or "PE relocation metadata unavailable")
            return {
                "functions_outlined": 0,
                "chunks_relocated": 0,
                "total_chunks": 0,
                "total_blocks": 0,
                "average_chunks_per_function": 0,
            }

        self._relocated_ranges = protected_ranges
        caves = [
            cave
            for cave in caves
            if not any(cave.address < end and start < cave.address + cave.size for start, end in protected_ranges)
        ]

        if self._session is not None:
            self._create_mutation_checkpoint("function_outlining")

        for func in functions:
            if len(outlined_functions) >= self.max_functions:
                break

            func_addr = func.get("addr", 0)
            func_name = func.get("name", f"func_{func_addr:x}")

            if func.get("size", 0) < MINIMUM_FUNCTION_SIZE:
                continue
            if not random.chance(self.probability):
                continue

            if unwind_frames and _function_overlaps_unwind_frame(func, unwind_frames):
                logger.debug("Cannot outline %s: unwind metadata covers function", func_name)
                continue

            blocks = self._get_basic_blocks(binary, func_addr)
            if not blocks:
                continue

            can_outline, reason = self._can_outline(blocks)
            if not can_outline:
                logger.debug(f"Cannot outline {func_name}: {reason}")
                continue

            chunks = self._split_into_chunks(blocks, binary, self.min_chunks, self.max_chunks)
            if len(chunks) < _MIN_OUTLINE_BLOCKS:
                continue

            outlined_func = OutlinedFunction(
                original_address=func_addr,
                original_name=func_name,
                chunks=chunks,
                entry_chunk=chunks[0].chunk_id if chunks else 0,
            )

            relocated_for_function = 0
            for chunk in chunks[1:]:
                relocated, cave_idx = self._relocate_chunk(
                    binary,
                    func_addr,
                    chunk,
                    caves,
                    cave_idx,
                )
                chunks_relocated += int(relocated)
                relocated_for_function += int(relocated)

            if relocated_for_function == 0:
                continue

            outlined_functions.append(outlined_func)
            total_chunks += len(chunks)
            total_blocks += len(blocks)
            logger.debug(f"Outlined {func_name}: {len(blocks)} blocks -> {len(chunks)} chunks")

        return {
            "functions_outlined": len(outlined_functions),
            "chunks_relocated": chunks_relocated,
            "total_chunks": total_chunks,
            "total_blocks": total_blocks,
            "average_chunks_per_function": total_chunks / max(len(outlined_functions), 1),
        }

    @staticmethod
    def _unsupported_elf_x86_64_result(binary: Any) -> dict[str, int | float] | None:
        """Reject non-ET_EXEC ELF x86-64 before generic cave relocation."""
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        is_elf_x86_64 = bool(
            arch_info.get("format") in {"ELF", "ELF64"}
            and arch_info.get("arch") == "x86"
            and arch_info.get("bits") == _ELF_X86_64_BITS
            and str(arch_info.get("endian", "little")).lower() == "little"
        )
        if not is_elf_x86_64:
            return None

        try:
            file_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            file_type = None
        if file_type in {"EXEC (Executable file)", "Executable file"}:
            return None
        logger.warning("Skipping unsupported ELF x86-64 outlining input; only ET_EXEC is supported")
        return {
            "functions_outlined": 0,
            "chunks_relocated": 0,
            "total_chunks": 0,
            "total_blocks": 0,
            "average_chunks_per_function": 0,
        }

    def _try_apply_pe_arm64(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any] | None:
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        return self._apply_pe_arm64(binary, functions) if self._is_pe_arm64(arch_info) else None

    def _try_apply_elf_arm64(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any] | None:
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if (
            arch_info.get("format") not in {"ELF", "ELF64"}
            or arch_info.get("bits") != _PE_ARM64_BITS
            or arch_info.get("arch") not in {"arm", "arm64", "aarch64"}
            or str(arch_info.get("machine", "")).lower() not in {"aarch64", "arm aarch64"}
            or str(arch_info.get("endian", "")).lower() != "little"
        ):
            return None
        return self._apply_elf_arm64(binary, functions)

    def _try_apply_elf_arm32(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any] | None:
        """Dispatch only exact little-endian ELF32 ARM/A32 images to the bounded implementation."""
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if (
            arch_info.get("format") not in {"ELF", "ELF32"}
            or arch_info.get("bits") != _ELF_ARM32_BITS
            or arch_info.get("arch") != "arm"
            or str(arch_info.get("machine", "")).lower() not in {"arm", "arm v7", "armv7"}
            or str(arch_info.get("endian", "")).lower() != "little"
        ):
            return None
        return self._apply_elf_arm32(binary, functions)

    @staticmethod
    def _elf_arm32_segment_safe(segment: dict[str, Any], file_size: int) -> bool:
        fields = tuple(segment.get(key) for key in ("vaddr", "offset", "filesz", "memsz", "flags", "align"))
        if not all(isinstance(value, int) for value in fields):
            return False
        address, offset, file_bytes, memory_bytes, flags, alignment = cast(tuple[int, int, int, int, int, int], fields)
        return bool(
            address >= 0
            and offset >= 0
            and file_bytes >= 0
            and file_bytes <= memory_bytes
            and offset + file_bytes <= file_size
            and flags & (_ELF_PF_W | _ELF_PF_X) != (_ELF_PF_W | _ELF_PF_X)
            and (
                alignment in {0, 1}
                or (alignment > 0 and not alignment & (alignment - 1) and address % alignment == offset % alignment)
            )
        )

    @staticmethod
    def _elf_arm32_text_range(binary: Any) -> tuple[int, int] | None:  # noqa: PLR0911
        """Return .text only for a static, file-backed, alias-free ELF32 ARM ET_EXEC image."""
        try:
            handler = ELFHandler(binary.path)
            header = handler._parse_elf_header()
            segments = handler.get_segments()
            sections = handler.get_sections()
            file_size = handler.binary_path.stat().st_size
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if (
            header is None
            or header.get("is_64bit")
            or not header.get("is_little_endian")
            or header.get("e_type") != _ELF_ET_EXEC
            or header.get("e_machine") != _ELF_EM_ARM
            or any(section.get("type") in {SHT_DYNAMIC, SHT_DYNSYM, SHT_REL, SHT_RELA} for section in sections)
            or any(section.get("name") in _UNWIND_SECTION_NAMES and section.get("size", 0) for section in sections)
            or any(segment.get("type") in {PT_DYNAMIC, PT_INTERP, PT_GNU_EH_FRAME} for segment in segments)
        ):
            return None
        loads = [segment for segment in segments if segment.get("type") == PT_LOAD]
        text_sections = [section for section in sections if section.get("name") == ".text"]
        if (
            not loads
            or len(text_sections) != 1
            or not all(FunctionOutliningPass._elf_arm32_segment_safe(segment, file_size) for segment in loads)
        ):
            return None
        text = text_sections[0]
        values = tuple(text.get(key) for key in ("vaddr", "offset", "size", "flags"))
        if not all(isinstance(value, int) for value in values):
            return None
        address, offset, size, flags = cast(tuple[int, int, int, int], values)
        if (
            address % 4
            or offset % 4
            or size <= 0
            or size % 4
            or offset + size > file_size
            or text.get("type") != SHT_PROGBITS
            or flags & (SHF_ALLOC | SHF_EXECINSTR) != (SHF_ALLOC | SHF_EXECINSTR)
            or flags & SHF_WRITE
        ):
            return None
        mapped = [
            segment
            for segment in loads
            if segment["flags"] & _ELF_PF_X
            and segment["offset"] <= offset
            and offset + size <= segment["offset"] + segment["filesz"]
            and segment["vaddr"] + offset - segment["offset"] == address
        ]
        if len(mapped) != 1:
            return None
        mask = _ELF_PAGE_SIZE - 1
        file_start = offset & ~mask
        file_end = (offset + size + mask) & ~mask
        virtual_start = address & ~mask
        for segment in loads:
            if segment is mapped[0]:
                continue
            segment_file_start = segment["offset"] & ~mask
            segment_file_end = (segment["offset"] + segment["filesz"] + mask) & ~mask
            if (
                max(file_start, segment_file_start) < min(file_end, segment_file_end)
                or max(address, segment["vaddr"]) < min(address + size, segment["vaddr"] + segment["memsz"])
                or (segment["vaddr"] & ~mask == virtual_start and segment["offset"] & ~mask != file_start)
            ):
                return None
        return address, size

    @staticmethod
    def _elf_arm32_caves(binary: Any, text_range: tuple[int, int]) -> list[CodeCave]:
        address, size = text_range
        try:
            text = next(section for section in binary.get_sections() if section.get("name") == ".text")
            if text.get("vaddr") != address or text.get("size") != size or "x" not in str(text.get("perm", "")):
                return []
            data = binary.read_bytes(address, size)
        except (AttributeError, OSError, RuntimeError, StopIteration, TypeError, ValueError):
            return []
        if len(data) != size:
            return []
        caves: list[CodeCave] = []
        run_start: int | None = None
        for offset in range(0, size, _ELF_ARM32_INSTRUCTION_SIZE):
            if data[offset : offset + _ELF_ARM32_INSTRUCTION_SIZE] == bytes(_ELF_ARM32_INSTRUCTION_SIZE):
                if run_start is None:
                    run_start = offset
            elif run_start is not None:
                caves.append(CodeCave(address + run_start, offset - run_start, ".text", True))
                run_start = None
        if run_start is not None:
            caves.append(CodeCave(address + run_start, size - run_start, ".text", True))
        return caves

    @staticmethod
    def _elf_arm32_references_absent(binary: Any, address: int, size: int) -> bool:
        try:
            for target in range(address, address + size, 4):
                xrefs = binary.r2.cmdj(f"axtj @ 0x{target:x}")
                if not isinstance(xrefs, list) or xrefs:
                    return False
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return True

    @staticmethod
    def _elf_arm32_reserved_ranges(binary: Any, functions: list[dict[str, Any]]) -> list[tuple[int, int]] | None:
        """Collect declared functions, symbols, and entrypoint, excluding only unowned zero padding."""
        try:
            entrypoint = ELFHandler(binary.path).get_entry_point()
            symbols = binary.r2.cmdj("isj")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(entrypoint, int) or not isinstance(symbols, list):
            return None
        declared_ranges: list[tuple[int, int]] = [(entrypoint, entrypoint + 1)]
        for symbol in symbols:
            if not isinstance(symbol, dict):
                return None
            address, size = symbol.get("vaddr"), symbol.get("size", 0)
            if not isinstance(address, int) or not isinstance(size, int) or address < 0 or size < 0:
                return None
            declared_ranges.append((address, address + max(size, 1)))
        ranges = list(declared_ranges)
        for function in functions:
            address, size = function.get("addr"), function.get("size")
            if not isinstance(address, int) or not isinstance(size, int) or address < 0 or size < 0:
                return None
            name = function.get("name")
            if (
                isinstance(name, str)
                and name.startswith("fcn.")
                and FunctionOutliningPass._elf_arm32_unowned_zero_function(binary, name, address, size, declared_ranges)
            ):
                continue
            ranges.append((address, address + max(size, 1)))
        return ranges

    @staticmethod
    def _elf_arm32_unowned_zero_function(
        binary: Any,
        name: str,
        address: int,
        size: int,
        declared_ranges: list[tuple[int, int]],
    ) -> bool:
        """Ignore a radare auto-function only when it is unreferenced all-zero padding."""
        try:
            parsed_address = int(name.removeprefix("fcn."), 16)
            if (
                parsed_address != address
                or size <= 0
                or size > _ELF_ARM32_MAX_FUNCTION_SIZE
                or size % _ELF_ARM32_INSTRUCTION_SIZE
                or any(start < address + size and address < end for start, end in declared_ranges)
            ):
                return False
            data = binary.read_bytes(address, size)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return (
            len(data) == size
            and data == bytes(size)
            and FunctionOutliningPass._elf_arm32_references_absent(binary, address, size)
        )

    @staticmethod
    def _elf_arm32_branch(source: int, target: int) -> bytes | None:
        delta = target - (source + 8)
        if delta % _ELF_ARM32_INSTRUCTION_SIZE:
            return None
        immediate = delta // _ELF_ARM32_INSTRUCTION_SIZE
        if not _MACHO_ARM32_BRANCH_MIN <= immediate <= _MACHO_ARM32_BRANCH_MAX:
            return None
        return (0xEA000000 | (immediate & 0xFFFFFF)).to_bytes(4, "little")

    @staticmethod
    def _elf_arm32_register_only(instructions: Any, address: int, size: int) -> bool:
        if not isinstance(instructions, list) or len(instructions) != size // _ELF_ARM32_INSTRUCTION_SIZE:
            return False
        allowed = {"add", "adds", "and", "ands", "cmp", "eor", "mov", "movs", "mvn", "orr", "sub", "subs", "tst"}
        for index, instruction in enumerate(instructions):
            if not isinstance(instruction, dict):
                return False
            disasm = str(instruction.get("disasm", "")).lower()
            parts = disasm.split(maxsplit=1)
            mnemonic = parts[0] if parts else ""
            operands = parts[1] if len(parts) > 1 else ""
            if (
                instruction.get("addr", instruction.get("offset")) != address + _ELF_ARM32_INSTRUCTION_SIZE * index
                or instruction.get("size") != _ELF_ARM32_INSTRUCTION_SIZE
                or instruction.get("reloc")
                or mnemonic not in allowed | ({"bx"} if index == len(instructions) - 1 else set())
                or (mnemonic == "bx" and operands.replace(" ", "") != "lr")
                or (mnemonic != "bx" and ("[" in operands or "pc" in operands or "r15" in operands or "lr" in operands))
            ):
                return False
        return str(instructions[-1].get("disasm", "")).lower().replace(" ", "") == "bxlr"

    def _apply_elf_arm32(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, int | float]:
        """Outline a complete A32 leaf function only when relocation and layout safety are proven."""
        result: dict[str, int | float] = {
            "functions_outlined": 0,
            "chunks_relocated": 0,
            "total_chunks": 0,
            "total_blocks": 0,
            "average_chunks_per_function": 0,
        }
        text_range = self._elf_arm32_text_range(binary)
        if text_range is None:
            return result
        text_address, text_size = text_range
        text_end = text_address + text_size
        reserved_ranges = self._elf_arm32_reserved_ranges(binary, functions)
        if reserved_ranges is None:
            return result
        caves = self._elf_arm32_caves(binary, text_range)
        self._relocated_ranges = []
        for function in functions:
            address, size = function.get("addr"), function.get("size")
            if (
                result["functions_outlined"] >= self.max_functions
                or not random.chance(self.probability)
                or not isinstance(address, int)
                or not isinstance(size, int)
                or address % _ELF_ARM32_INSTRUCTION_SIZE
                or size < _ELF_ARM32_MIN_FUNCTION_SIZE
                or size > _ELF_ARM32_MAX_FUNCTION_SIZE
                or size % _ELF_ARM32_INSTRUCTION_SIZE
                or not text_address <= address < address + size <= text_end
                or any(
                    other is not function
                    and isinstance(other.get("addr"), int)
                    and isinstance(other.get("size"), int)
                    and address < other["addr"] + other["size"]
                    and other["addr"] < address + size
                    for other in functions
                )
            ):
                continue
            try:
                instructions = binary.r2.cmdj(f"pdj {size // 4} @ 0x{address:x}")
                original = binary.read_bytes(address, size)
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                continue
            if (
                len(original) != size
                or not self._elf_arm32_register_only(instructions, address, size)
                or not self._elf_arm32_references_absent(binary, address + 4, size - 4)
            ):
                continue
            cave_location = next(
                (
                    (index, cave.address)
                    for index, cave in enumerate(caves)
                    if cave.size >= size
                    and not (address < cave.address + size and cave.address < address + size)
                    and text_address <= cave.address < cave.address + size <= text_end
                    and not any(
                        cave.address < reserved_end and reserved_start < cave.address + size
                        for reserved_start, reserved_end in reserved_ranges
                    )
                    and self._elf_arm32_references_absent(binary, cave.address, size)
                ),
                None,
            )
            if cave_location is None:
                continue
            cave_index, cave_address = cave_location
            branch = self._elf_arm32_branch(address, cave_address)
            if branch is None:
                continue
            replacement = branch + _MACHO_ARM32_NOP * (size // 4 - 1)
            try:
                cave_bytes = bytes(binary.read_bytes(cave_address, size))
                if len(cave_bytes) != size or cave_bytes != bytes(size):
                    continue
                if not self._write_architecture_transaction(
                    binary,
                    [
                        (cave_address, original, cave_bytes, "ELF ARM32 cave"),
                        (address, replacement, original, "ELF ARM32 entry"),
                    ],
                ):
                    continue
            except MutationRollbackError:
                raise
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                continue
            self._record_mutation(
                function_address=address,
                start_address=address,
                end_address=address + size - 1,
                original_bytes=original,
                mutated_bytes=replacement,
                original_disasm="; ".join(str(insn.get("disasm", "")) for insn in instructions[:3]),
                mutated_disasm=f"b 0x{cave_address:x} (outlined A32 function)",
                mutation_kind="function_outlining",
            )
            self._relocated_ranges.append((address, address + size))
            cave = caves[cave_index]
            caves[cave_index] = CodeCave(cave_address + size, cave.size - size, cave.section, cave.is_executable)
            result.update(
                functions_outlined=1,
                chunks_relocated=1,
                total_chunks=1,
                total_blocks=1,
                average_chunks_per_function=1.0,
            )
            break
        return result

    @staticmethod
    def _elf_arm64_segment_safe(segment: dict[str, Any], file_size: int) -> bool:
        values = tuple(segment.get(key) for key in ("vaddr", "offset", "filesz", "memsz", "flags", "align"))
        if not all(isinstance(value, int) for value in values):
            return False
        address, offset, file_bytes, memory_bytes, flags, alignment = cast(tuple[int, int, int, int, int, int], values)
        return bool(
            offset >= 0
            and address >= 0
            and file_bytes >= 0
            and file_bytes <= memory_bytes
            and offset + file_bytes <= file_size
            and flags & (_ELF_PF_W | _ELF_PF_X) != (_ELF_PF_W | _ELF_PF_X)
            and (alignment in {0, 1} or (not alignment & (alignment - 1) and address % alignment == offset % alignment))
        )

    @staticmethod
    def _elf_arm64_page_alias(text: dict[str, Any], loads: list[dict[str, Any]], mapped: dict[str, Any]) -> bool:
        address, offset, size = text["vaddr"], text["offset"], text["size"]
        mask = _ELF_PAGE_SIZE - 1
        file_start, file_end = offset & ~mask, (offset + size + mask) & ~mask
        address_page = address & ~mask
        for segment in loads:
            if segment is mapped:
                continue
            segment_start = segment["offset"] & ~mask
            segment_end = (segment["offset"] + segment["filesz"] + mask) & ~mask
            if max(file_start, segment_start) < min(file_end, segment_end):
                return True
            if max(address, segment["vaddr"]) < min(address + size, segment["vaddr"] + segment["memsz"]):
                return True
            if segment["vaddr"] & ~mask == address_page and segment["offset"] & ~mask != file_start:
                return True
        return False

    @staticmethod
    def _elf_arm64_text_section_safe(section: dict[str, Any], file_size: int) -> bool:
        values = tuple(section.get(key) for key in ("vaddr", "offset", "size", "flags"))
        if not all(isinstance(value, int) for value in values):
            return False
        address, offset, size, flags = cast(tuple[int, int, int, int], values)
        return bool(
            address % _PE_ARM64_INSTRUCTION_SIZE == 0
            and offset % _PE_ARM64_INSTRUCTION_SIZE == 0
            and section.get("type") == SHT_PROGBITS
            and size > 0
            and offset + size <= file_size
            and flags & (SHF_ALLOC | SHF_EXECINSTR) == (SHF_ALLOC | SHF_EXECINSTR)
            and not flags & SHF_WRITE
        )

    @staticmethod
    def _elf_arm64_text_range(binary: Any) -> tuple[int, int] | None:
        """Return .text only for a static, file-backed, alias-free ELF64 AArch64 image."""
        try:
            handler = ELFHandler(binary.path)
            header, segments, sections = handler._parse_elf_header(), handler.get_segments(), handler.get_sections()
            file_size = handler.binary_path.stat().st_size
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        unwind_sections = {
            ".eh_frame",
            ".eh_frame_hdr",
            ".gcc_except_table",
            ".ARM.exidx",
            ".ARM.extab",
            ".pdata",
            ".xdata",
        }
        if (
            header is None
            or not header.get("is_64bit")
            or not header.get("is_little_endian")
            or header.get("e_type") != _ELF_ET_EXEC
            or header.get("e_machine") != _ELF_EM_AARCH64
            or any(s.get("type") in {SHT_DYNAMIC, SHT_DYNSYM, SHT_REL, SHT_RELA} for s in sections)
            or any(s.get("name") in unwind_sections and s.get("size", 0) for s in sections)
            or any(s.get("type") in {PT_DYNAMIC, PT_INTERP, PT_GNU_EH_FRAME} for s in segments)
        ):
            return None
        loads = [segment for segment in segments if segment.get("type") == PT_LOAD]
        text_sections = [section for section in sections if section.get("name") == ".text"]
        if (
            not loads
            or len(text_sections) != 1
            or not all(FunctionOutliningPass._elf_arm64_segment_safe(p, file_size) for p in loads)
        ):
            return None
        text = text_sections[0]
        values = tuple(text.get(key) for key in ("vaddr", "offset", "size", "flags"))
        if not FunctionOutliningPass._elf_arm64_text_section_safe(text, file_size):
            return None
        address, offset, size, _flags = cast(tuple[int, int, int, int], values)
        mapped = [
            segment
            for segment in loads
            if segment["flags"] & _ELF_PF_X
            and segment["offset"] <= offset
            and offset + size <= segment["offset"] + segment["filesz"]
            and segment["vaddr"] + offset - segment["offset"] == address
        ]
        if len(mapped) != 1 or FunctionOutliningPass._elf_arm64_page_alias(text, loads, mapped[0]):
            return None
        return address, size

    @staticmethod
    def _elf_arm64_caves(binary: Any, text_range: tuple[int, int]) -> list[CodeCave]:
        address, size = text_range
        try:
            text = next(section for section in binary.get_sections() if section.get("name") == ".text")
            if text.get("vaddr") != address or text.get("size") != size or "x" not in str(text.get("perm", "")):
                return []
            data = binary.read_bytes(address, size)
        except (AttributeError, OSError, RuntimeError, StopIteration, TypeError, ValueError):
            return []
        if len(data) != size:
            return []
        caves: list[CodeCave] = []
        start: int | None = None
        for offset in range(0, size, _PE_ARM64_INSTRUCTION_SIZE):
            if data[offset : offset + _PE_ARM64_INSTRUCTION_SIZE] == bytes(_PE_ARM64_INSTRUCTION_SIZE):
                if start is None:
                    start = offset
            elif start is not None:
                caves.append(CodeCave(address + start, offset - start, ".text", True))
                start = None
        if start is not None:
            caves.append(CodeCave(address + start, size - start, ".text", True))
        return caves

    def _apply_elf_arm64(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, int | float]:
        result: dict[str, int | float] = {
            "functions_outlined": 0,
            "chunks_relocated": 0,
            "total_chunks": 0,
            "total_blocks": 0,
            "average_chunks_per_function": 0,
        }
        text_range = self._elf_arm64_text_range(binary)
        if text_range is None:
            return result
        return self._apply_arm64_chunks(binary, functions, self._elf_arm64_caves(binary, text_range))

    def _try_apply_pe_armnt(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any] | None:
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if (
            arch_info.get("format") != "PE32"
            or arch_info.get("arch") != "arm"
            or arch_info.get("bits") != _PE_ARMNT_BITS
        ):
            return None
        return self._apply_pe_armnt(binary, functions)

    def _try_apply_macho_arm64(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any] | None:
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if (
            arch_info.get("format") != "MACH064"
            or arch_info.get("bits") != _PE_ARM64_BITS
            or arch_info.get("arch") not in {"arm", "arm64", "aarch64"}
        ):
            return None
        return self._apply_macho_arm64(binary, functions)

    def _try_apply_macho_arm32(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any] | None:
        try:
            arch_info = binary.get_arch_info()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if (
            arch_info.get("format") not in {"MACH0", "MACH032"}
            or arch_info.get("arch") != "arm"
            or arch_info.get("bits") != _MACHO_ARM32_BITS
            or arch_info.get("endian") != "little"
        ):
            return None
        try:
            file_type = (binary.r2.cmdj("ij") or {}).get("core", {}).get("type")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return self._empty_macho_arm32_result()
        if file_type != "Relocatable object":
            return self._empty_macho_arm32_result()
        return self._apply_macho_arm32(binary, functions)

    @staticmethod
    def _empty_macho_arm32_result() -> dict[str, int]:
        return {
            "functions_outlined": 0,
            "chunks_relocated": 0,
            "total_chunks": 0,
            "total_blocks": 0,
            "average_chunks_per_function": 0,
        }

    @staticmethod
    def _macho_arm32_has_no_relocations(binary: Any) -> bool:
        if not MACHO_LIEF_AVAILABLE:
            return False
        try:
            image = MachOHandler(binary.path)._parse_lief()
            if image is None:
                return False
            return bool(
                int(image.header.cpu_type) == _MACHO_ARM32_CPU_TYPE
                and int(image.header.file_type) == _MACHO_OBJECT_FILE_TYPE
                and image.sections
                and not list(image.relocations)
                and all(not list(section.relocations) for section in image.sections)
            )
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError, OverflowError):
            return False

    @staticmethod
    def _macho_arm32_caves(binary: Any) -> list[CodeCave]:
        try:
            text = next(section for section in binary.get_sections() if section.get("name", "").endswith("__text"))
            start, size = text.get("vaddr"), text.get("size")
            if not isinstance(start, int) or start % 4 or not isinstance(size, int) or "x" not in text.get("perm", ""):
                return []
            data = binary.read_bytes(start, size)
        except (AttributeError, OSError, RuntimeError, StopIteration, TypeError, ValueError):
            return []
        if len(data) != size:
            return []
        caves: list[CodeCave] = []
        run_start: int | None = None
        for offset in range(0, size, 4):
            if data[offset : offset + 4] == bytes(4):
                if run_start is None:
                    run_start = offset
            elif run_start is not None:
                caves.append(CodeCave(start + run_start, offset - run_start, text["name"], True))
                run_start = None
        if run_start is not None:
            caves.append(CodeCave(start + run_start, size - run_start, text["name"], True))
        return caves

    @staticmethod
    def _macho_arm32_cave_is_unreferenced(binary: Any, address: int, size: int) -> bool:
        try:
            for target in range(address, address + size, 4):
                xrefs = binary.r2.cmdj(f"axtj @ 0x{target:x}")
                if not isinstance(xrefs, list) or xrefs:
                    return False
            return True
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False

    @staticmethod
    def _macho_arm32_branch(source: int, target: int) -> bytes | None:
        delta = target - (source + 8)
        if delta % 4:
            return None
        immediate = delta // 4
        if not _MACHO_ARM32_BRANCH_MIN <= immediate <= _MACHO_ARM32_BRANCH_MAX:
            return None
        return (0xEA000000 | (immediate & 0xFFFFFF)).to_bytes(4, "little")

    def _apply_macho_arm32(  # noqa: PLR0912, PLR0915
        self, binary: Any, functions: list[dict[str, Any]]
    ) -> dict[str, int | float]:
        result: dict[str, int | float] = {
            "functions_outlined": 0,
            "chunks_relocated": 0,
            "total_chunks": 0,
            "total_blocks": 0,
        }
        if not self._macho_arm32_has_no_relocations(binary):
            return {**result, "average_chunks_per_function": 0}
        try:
            sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return {**result, "average_chunks_per_function": 0}
        if any(section.get("name", "").rstrip("\x00") in _UNWIND_SECTION_NAMES for section in sections):
            return {**result, "average_chunks_per_function": 0}
        caves = self._macho_arm32_caves(binary)
        self._relocated_ranges = []
        for function in functions:
            address, size = function.get("addr"), function.get("size")
            if (
                result["functions_outlined"] >= self.max_functions
                or not random.chance(self.probability)
                or not isinstance(address, int)
                or not isinstance(size, int)
                or address % 4
                or size < _MACHO_ARM32_MIN_BLOCK_SIZE
                or size > _MACHO_ARM32_MAX_BLOCK_SIZE
                or size % 4
            ):
                continue
            blocks = self._get_basic_blocks(binary, address)
            if len(blocks) != 1 or blocks[0].get("addr") != address or blocks[0].get("size") != size:
                continue
            try:
                instructions = binary.r2.cmdj(f"pdj {size // 4} @ 0x{address:x}")
                original = binary.read_bytes(address, size)
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                continue
            if not isinstance(instructions, list) or len(original) != size or len(instructions) * 4 != size:
                continue
            valid = True
            for index, instruction in enumerate(instructions):
                disasm = str(instruction.get("disasm", "")).lower()
                parts = disasm.split(maxsplit=1)
                mnemonic = parts[0] if parts else ""
                if (
                    instruction.get("addr", instruction.get("offset")) != address + index * 4
                    or instruction.get("size") != _MACHO_ARM32_INSTRUCTION_SIZE
                    or instruction.get("reloc")
                    or mnemonic not in _MACHO_ARM32_REGISTER_MNEMONICS
                    or "pc" in disasm
                    or "r15" in disasm
                    or (index == len(instructions) - 1 and disasm.replace(" ", "") not in {"bxlr", "bxr14"})
                    or (index != len(instructions) - 1 and mnemonic == "bx")
                ):
                    valid = False
                    break
            if not valid or any(
                not self._macho_arm32_cave_is_unreferenced(binary, target, 4)
                for target in range(address + 4, address + size, 4)
            ):
                continue
            cave_location = next(
                (
                    (index, cave.address)
                    for index, cave in enumerate(caves)
                    if cave.size >= size and self._macho_arm32_cave_is_unreferenced(binary, cave.address, size)
                ),
                None,
            )
            if cave_location is None:
                continue
            cave_index, cave_address = cave_location
            branch = self._macho_arm32_branch(address, cave_address)
            if branch is None:
                continue
            replacement = branch + _MACHO_ARM32_NOP * (size // 4 - 1)
            try:
                cave_bytes = bytes(binary.read_bytes(cave_address, size))
                if len(cave_bytes) != size:
                    continue
                validation_baseline = {}
                if self._validation_manager is not None:
                    validation_baseline = self._validation_manager.capture_structural_baseline(binary, address)
                if not self._write_architecture_transaction(
                    binary,
                    [
                        (cave_address, original, cave_bytes, "Mach-O ARM32 cave"),
                        (address, replacement, original, "Mach-O ARM32 entry"),
                    ],
                ):
                    continue
            except MutationRollbackError:
                raise
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                continue
            record = self._record_mutation(
                function_address=address,
                start_address=address,
                end_address=address + size - 1,
                original_bytes=original,
                mutated_bytes=replacement,
                original_disasm="; ".join(str(instruction.get("disasm", "")) for instruction in instructions[:3]),
                mutated_disasm=f"b 0x{cave_address:x} (outlined A32 function)",
                mutation_kind="function_outlining",
                metadata={"structural_baseline": validation_baseline},
            )
            touched = [
                (cave_address, cave_bytes, "Mach-O ARM32 cave"),
                (address, original, "Mach-O ARM32 entry"),
            ]
            if not self._validate_relocation(binary, record, touched):
                continue
            self._relocated_ranges.append((address, address + size))
            cave = caves[cave_index]
            caves[cave_index] = CodeCave(cave_address + size, cave.size - size, cave.section, cave.is_executable)
            result["functions_outlined"] = 1
            result["chunks_relocated"] = 1
            result["total_chunks"] = 1
            result["total_blocks"] = 1
            break
        result["average_chunks_per_function"] = float(result["chunks_relocated"])
        return result

    @staticmethod
    def _macho_arm64_has_no_relocations(binary: Any) -> bool:
        if not MACHO_LIEF_AVAILABLE:
            return False
        try:
            image = MachOHandler(binary.path)._parse_lief()
            if image is None:
                return False
            header = image.header
            sections = list(image.sections)
            return bool(
                int(header.cpu_type) == _MACHO_ARM64_CPU_TYPE
                and int(header.file_type) == _MACHO_OBJECT_FILE_TYPE
                and sections
                and not list(image.relocations)
                and all(not list(section.relocations) for section in sections)
            )
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError, OverflowError):
            return False

    @staticmethod
    def _macho_arm64_caves(binary: Any) -> list[CodeCave]:
        try:
            text = next(section for section in binary.get_sections() if section.get("name", "").endswith("__text"))
            start = text.get("vaddr")
            size = text.get("size")
            if (
                not isinstance(start, int)
                or start % _PE_ARM64_INSTRUCTION_SIZE
                or not isinstance(size, int)
                or "x" not in text.get("perm", "")
            ):
                return []
            data = binary.read_bytes(start, size)
        except (AttributeError, OSError, RuntimeError, StopIteration, TypeError, ValueError):
            return []
        if len(data) != size:
            return []

        caves: list[CodeCave] = []
        run_start: int | None = None
        for offset in range(0, size, _PE_ARM64_INSTRUCTION_SIZE):
            if data[offset : offset + _PE_ARM64_INSTRUCTION_SIZE] == bytes(_PE_ARM64_INSTRUCTION_SIZE):
                if run_start is None:
                    run_start = offset
            elif run_start is not None:
                caves.append(CodeCave(start + run_start, offset - run_start, "__text", True))
                run_start = None
        if run_start is not None:
            caves.append(CodeCave(start + run_start, size - run_start, "__text", True))
        return caves

    def _apply_macho_arm64(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any]:
        """Outline register-only AArch64 chunks in relocation-free Mach-O objects."""
        result: dict[str, int | float] = {
            "functions_outlined": 0,
            "chunks_relocated": 0,
            "total_chunks": 0,
            "total_blocks": 0,
        }
        if not self._macho_arm64_has_no_relocations(binary):
            return {**result, "average_chunks_per_function": 0}
        try:
            sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return {**result, "average_chunks_per_function": 0}
        if any(section.get("name", "").lower().endswith(tuple(_UNWIND_SECTION_NAMES)) for section in sections):
            return {**result, "average_chunks_per_function": 0}

        return self._apply_arm64_chunks(binary, functions, self._macho_arm64_caves(binary))

    @staticmethod
    def _is_pe_arm64(arch_info: dict[str, Any]) -> bool:
        return bool(
            arch_info.get("format") == "PE32+"
            and arch_info.get("machine") == "ARM64"
            and arch_info.get("bits") == _PE_ARM64_BITS
            and arch_info.get("endian") == "little"
        )

    @staticmethod
    def _arm64_branch(target: int, address: int) -> bytes | None:
        offset = target - address
        if offset % _PE_ARM64_INSTRUCTION_SIZE or not -(1 << 27) <= offset < _PE_ARM64_BRANCH_LIMIT:
            return None
        return (0x14000000 | ((offset >> 2) & 0x03FFFFFF)).to_bytes(_PE_ARM64_INSTRUCTION_SIZE, "little")

    @staticmethod
    def _pe_arm64_has_no_relocations(binary: Any) -> bool:
        if not LIEF_AVAILABLE:
            return False
        try:
            image = PEHandler(binary.path)._parse_lief()
            return bool(
                image is not None
                and int(image.header.machine) == _PE_ARM64_MACHINE
                and not int(image.header.characteristics) & _PE_RELOCS_STRIPPED
                and not image.has_relocations
            )
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError, OverflowError):
            return False

    @staticmethod
    def _pe_arm64_caves(binary: Any) -> list[CodeCave]:
        try:
            text = next(section for section in binary.get_sections() if section.get("name") == ".text")
            start = text.get("vaddr")
            size = min(text.get("size", 0), text.get("vsize", text.get("size", 0)))
            if not isinstance(start, int) or start % _PE_ARM64_INSTRUCTION_SIZE or not isinstance(size, int):
                return []
            data = binary.read_bytes(start, size)
        except (AttributeError, OSError, RuntimeError, StopIteration, TypeError, ValueError):
            return []
        if len(data) != size:
            return []

        caves: list[CodeCave] = []
        run_start: int | None = None
        for offset in range(0, size, _PE_ARM64_INSTRUCTION_SIZE):
            if data[offset : offset + _PE_ARM64_INSTRUCTION_SIZE] == bytes(_PE_ARM64_INSTRUCTION_SIZE):
                if run_start is None:
                    run_start = offset
            elif run_start is not None:
                caves.append(CodeCave(start + run_start, offset - run_start, ".text", True))
                run_start = None
        if run_start is not None:
            caves.append(CodeCave(start + run_start, size - run_start, ".text", True))
        return caves

    @staticmethod
    def _pe_arm64_cave_is_unreferenced(binary: Any, address: int, size: int) -> bool:
        try:
            for target in range(address, address + size, _PE_ARM64_INSTRUCTION_SIZE):
                xrefs = binary.r2.cmdj(f"axtj @ 0x{target:x}")
                if not isinstance(xrefs, list) or xrefs:
                    return False
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return True

    @staticmethod
    def _pe_arm64_decode_block(
        binary: Any, block: dict[str, Any], block_index: int, branch_targets: tuple[int, ...]
    ) -> OutlinedChunk | None:
        address, size = block.get("addr"), block.get("size")
        if (
            not isinstance(address, int)
            or not isinstance(size, int)
            or address % _PE_ARM64_INSTRUCTION_SIZE
            or size < _PE_ARM64_INSTRUCTION_SIZE
            or size % _PE_ARM64_INSTRUCTION_SIZE
        ):
            return None
        try:
            decoded = binary.r2.cmdj(f"pdj {size // _PE_ARM64_INSTRUCTION_SIZE} @ 0x{address:x}")
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(decoded, list):
            return None
        end = address + size
        instructions = [
            instruction
            for instruction in decoded
            if isinstance(instruction.get("addr", instruction.get("offset")), int)
            and address <= instruction.get("addr", instruction.get("offset")) < end
        ]
        if sum(instruction.get("size", 0) for instruction in instructions) != size:
            return None
        return OutlinedChunk(block_index, address, instructions, branch_targets=branch_targets)

    @staticmethod
    def _pe_arm64_decode_prefix(binary: Any, chunk: OutlinedChunk) -> tuple[int, int, str, bytes] | None:
        if not chunk.instructions:
            return None
        address = chunk.original_address
        prefix: list[dict[str, Any]] = []
        expected = address
        for instruction in chunk.instructions:
            if (
                instruction.get("addr", instruction.get("offset")) != expected
                or instruction.get("size") != _PE_ARM64_INSTRUCTION_SIZE
            ):
                break
            mnemonic = str(instruction.get("disasm", "")).split(maxsplit=1)[0].lower()
            if mnemonic not in _PE_ARM64_REGISTER_MNEMONICS:
                break
            prefix.append(instruction)
            expected += _PE_ARM64_INSTRUCTION_SIZE
        if not prefix:
            return None
        prefix_size = sum(instruction["size"] for instruction in prefix)
        original = binary.read_bytes(address, prefix_size)
        if len(original) != prefix_size or prefix_size % _PE_ARM64_INSTRUCTION_SIZE:
            return None
        disasm = "; ".join(str(instruction.get("disasm", "")) for instruction in prefix[:3])
        return address, prefix_size, disasm, bytes(original)

    def _pe_arm64_outline_chunk(  # noqa: PLR0911
        self,
        binary: Any,
        function_address: int,
        chunk: OutlinedChunk,
        caves: list[CodeCave],
        cave_index: int,
    ) -> int | None:
        chunk_data = self._pe_arm64_decode_prefix(binary, chunk)
        if chunk_data is None:
            return None
        first, size, disasm, original = chunk_data
        end = first + size
        if any(first < target < end for target in chunk.branch_targets) or any(
            first < prior_end and prior_start < end for prior_start, prior_end in self._relocated_ranges
        ):
            return None
        if not self._pe_arm64_cave_is_unreferenced(
            binary, first + _PE_ARM64_INSTRUCTION_SIZE, size - _PE_ARM64_INSTRUCTION_SIZE
        ):
            return None
        needed = size + _PE_ARM64_INSTRUCTION_SIZE
        cave_location = next(
            (
                (index, cave.address)
                for index, cave in enumerate(caves[cave_index:], cave_index)
                if cave.size >= needed and self._pe_arm64_cave_is_unreferenced(binary, cave.address, needed)
            ),
            None,
        )
        if cave_location is None:
            return None
        allocated_index, cave_address = cave_location
        return_branch = self._arm64_branch(end, cave_address + size)
        entry_branch = self._arm64_branch(cave_address, first)
        if return_branch is None or entry_branch is None:
            return None
        cave_bytes = binary.read_bytes(cave_address, needed)
        if len(cave_bytes) != needed:
            return None
        validation_baseline = {}
        if self._validation_manager is not None:
            validation_baseline = self._validation_manager.capture_structural_baseline(binary, function_address)
        replacement = entry_branch + _PE_ARM64_NOP * (size // _PE_ARM64_INSTRUCTION_SIZE - 1)
        try:
            if not self._write_architecture_transaction(
                binary,
                [
                    (cave_address, original + return_branch, bytes(cave_bytes), "PE ARM64 cave"),
                    (first, replacement, original, "PE ARM64 entry"),
                ],
            ):
                return None
        except MutationRollbackError:
            raise
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        record = self._record_mutation(
            function_address=function_address,
            start_address=first,
            end_address=end - 1,
            original_bytes=original,
            mutated_bytes=replacement,
            original_disasm=disasm,
            mutated_disasm=f"b 0x{cave_address:x} (outlined ARM64 chunk)",
            mutation_kind="function_outlining",
            metadata={"structural_baseline": validation_baseline},
        )
        touched = [
            (cave_address, bytes(cave_bytes), "ARM64 cave"),
            (first, original, "ARM64 entry"),
        ]
        if not self._validate_relocation(binary, record, touched):
            return None
        self._relocated_ranges.append((first, end))
        cave = caves[allocated_index]
        caves[allocated_index] = CodeCave(cave_address + needed, cave.size - needed, cave.section, cave.is_executable)
        return allocated_index

    def _apply_pe_arm64(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any]:
        """Outline only register-only prefixes in relocation-free PE ARM64 images."""
        # shortcut: no relocations or unwind metadata; add their repair before widening this PE ARM64 cell.
        result: dict[str, int | float] = {
            "functions_outlined": 0,
            "chunks_relocated": 0,
            "total_chunks": 0,
            "total_blocks": 0,
        }
        if not self._pe_arm64_has_no_relocations(binary):
            return {**result, "average_chunks_per_function": 0}
        try:
            sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return {**result, "average_chunks_per_function": 0}
        if any(section.get("name", "").rstrip("\x00") in _PE_ARM64_UNWIND_SECTIONS for section in sections):
            return {**result, "average_chunks_per_function": 0}

        return self._apply_arm64_chunks(binary, functions, self._pe_arm64_caves(binary))

    @staticmethod
    def _pe_armnt_has_no_relocations(binary: Any) -> bool:
        if not LIEF_AVAILABLE:
            return False
        try:
            image = PEHandler(binary.path)._parse_lief()
            return bool(
                image is not None and int(image.header.machine) == _PE_ARMNT_MACHINE and not image.has_relocations
            )
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError, OverflowError):
            return False

    @staticmethod
    def _pe_armnt_caves(binary: Any) -> list[CodeCave]:
        try:
            text = next(section for section in binary.get_sections() if section.get("name") == ".text")
            start = text.get("vaddr")
            size = min(text.get("size", 0), text.get("vsize", text.get("size", 0)))
            if not isinstance(start, int) or start % _PE_ARMNT_INSTRUCTION_SIZE or not isinstance(size, int):
                return []
            if "x" not in text.get("perm", ""):
                return []
            data = binary.read_bytes(start, size)
        except (AttributeError, OSError, RuntimeError, StopIteration, TypeError, ValueError):
            return []
        if len(data) != size:
            return []

        caves: list[CodeCave] = []
        run_start: int | None = None
        for offset in range(0, size, _PE_ARMNT_INSTRUCTION_SIZE):
            if data[offset : offset + _PE_ARMNT_INSTRUCTION_SIZE] == b"\x00\x00":
                if run_start is None:
                    run_start = offset
            elif run_start is not None:
                caves.append(CodeCave(start + run_start, offset - run_start, ".text", True))
                run_start = None
        if run_start is not None:
            caves.append(CodeCave(start + run_start, size - run_start, ".text", True))
        return caves

    @staticmethod
    def _pe_armnt_cave_is_unreferenced(binary: Any, address: int, size: int) -> bool:
        try:
            for target in range(address, address + size, _PE_ARMNT_INSTRUCTION_SIZE):
                xrefs = binary.r2.cmdj(f"axtj @ 0x{target:x}")
                if not isinstance(xrefs, list) or xrefs:
                    return False
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return False
        return True

    @staticmethod
    def _pe_armnt_movs_prefix(binary: Any, block: dict[str, Any]) -> tuple[int, str, bytes] | None:
        address, size = block.get("addr"), block.get("size")
        if not isinstance(address, int) or not isinstance(size, int) or address % _PE_ARMNT_INSTRUCTION_SIZE:
            return None
        try:
            decoded = binary.r2.cmdj(f"pdj {size // _PE_ARMNT_INSTRUCTION_SIZE} @ 0x{address:x}")
            original = binary.read_bytes(address, _PE_ARMNT_INSTRUCTION_SIZE)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        if not isinstance(decoded, list) or len(original) != _PE_ARMNT_INSTRUCTION_SIZE:
            return None
        instruction = next(
            (item for item in decoded if item.get("addr", item.get("offset")) == address),
            None,
        )
        if instruction is None or instruction.get("size") != _PE_ARMNT_INSTRUCTION_SIZE:
            return None
        # Thumb MOVS Rd,#imm8 is register-only and safe to move without relocation.
        if int.from_bytes(original, "little") & _PE_ARMNT_MOVS_IMMEDIATE_MASK != _PE_ARMNT_MOVS_IMMEDIATE_OPCODE:
            return None
        return address, str(instruction.get("disasm", "movs")), bytes(original)

    @staticmethod
    def _thumb_branch(target: int, address: int) -> bytes | None:
        offset = target - (address + 4)
        if offset % 2 or not -_PE_ARMNT_BRANCH_LIMIT <= offset < _PE_ARMNT_BRANCH_LIMIT:
            return None
        return (0xE000 | ((offset >> 1) & 0x7FF)).to_bytes(_PE_ARMNT_INSTRUCTION_SIZE, "little")

    def _pe_armnt_outline_movs(  # noqa: PLR0911
        self,
        binary: Any,
        function_address: int,
        block: dict[str, Any],
        caves: list[CodeCave],
        cave_index: int,
    ) -> int | None:
        decoded = self._pe_armnt_movs_prefix(binary, block)
        if decoded is None:
            return None
        first, disasm, original = decoded
        end = first + _PE_ARMNT_INSTRUCTION_SIZE
        if any(first < prior_end and prior_start < end for prior_start, prior_end in self._relocated_ranges):
            return None
        # Keep the original entry address as a trampoline; reject references into the moved bytes.
        if not self._pe_armnt_cave_is_unreferenced(binary, first + 1, 1):
            return None
        cave_location = next(
            (
                (index, cave.address)
                for index, cave in enumerate(caves[cave_index:], cave_index)
                if cave.size >= 2 * _PE_ARMNT_INSTRUCTION_SIZE
                and self._pe_armnt_cave_is_unreferenced(binary, cave.address, 2 * _PE_ARMNT_INSTRUCTION_SIZE)
            ),
            None,
        )
        if cave_location is None:
            return None
        allocated_index, cave_address = cave_location
        entry_branch = self._thumb_branch(cave_address, first)
        return_branch = self._thumb_branch(
            first + _PE_ARMNT_INSTRUCTION_SIZE, cave_address + _PE_ARMNT_INSTRUCTION_SIZE
        )
        if entry_branch is None or return_branch is None:
            return None
        try:
            cave_size = 2 * _PE_ARMNT_INSTRUCTION_SIZE
            cave_bytes = bytes(binary.read_bytes(cave_address, cave_size))
            if len(cave_bytes) != cave_size:
                return None
            validation_baseline = {}
            if self._validation_manager is not None:
                validation_baseline = self._validation_manager.capture_structural_baseline(binary, function_address)
            if not self._write_architecture_transaction(
                binary,
                [
                    (cave_address, original + return_branch, cave_bytes, "PE ARMNT cave"),
                    (first, entry_branch, original, "PE ARMNT entry"),
                ],
            ):
                return None
        except MutationRollbackError:
            raise
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return None
        record = self._record_mutation(
            function_address=function_address,
            start_address=first,
            end_address=first + _PE_ARMNT_INSTRUCTION_SIZE - 1,
            original_bytes=original,
            mutated_bytes=entry_branch,
            original_disasm=disasm,
            mutated_disasm=f"b 0x{cave_address:x} (outlined Thumb instruction)",
            mutation_kind="function_outlining",
            metadata={"structural_baseline": validation_baseline},
        )
        touched = [
            (cave_address, cave_bytes, "PE ARMNT cave"),
            (first, original, "PE ARMNT entry"),
        ]
        if not self._validate_relocation(binary, record, touched):
            return None
        self._relocated_ranges.append((first, first + _PE_ARMNT_INSTRUCTION_SIZE))
        cave = caves[allocated_index]
        caves[allocated_index] = CodeCave(
            cave_address + 2 * _PE_ARMNT_INSTRUCTION_SIZE,
            cave.size - 2 * _PE_ARMNT_INSTRUCTION_SIZE,
            cave.section,
            cave.is_executable,
        )
        return allocated_index

    def _apply_pe_armnt(self, binary: Any, functions: list[dict[str, Any]]) -> dict[str, Any]:
        """Outline only Thumb MOVS-immediate instructions in relocation-free PE ARMNT images."""
        result: dict[str, int | float] = {
            "functions_outlined": 0,
            "chunks_relocated": 0,
            "total_chunks": 0,
            "total_blocks": 0,
        }
        if not self._pe_armnt_has_no_relocations(binary):
            return {**result, "average_chunks_per_function": 0}
        try:
            sections = binary.get_sections()
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            return {**result, "average_chunks_per_function": 0}
        if any(section.get("name", "").rstrip("\x00") in _PE_ARM64_UNWIND_SECTIONS for section in sections):
            return {**result, "average_chunks_per_function": 0}

        caves = self._pe_armnt_caves(binary)
        self._relocated_ranges = []
        cave_index = 0
        for function in functions:
            if result["functions_outlined"] >= self.max_functions or not random.chance(self.probability):
                continue
            address = function.get("addr")
            if not isinstance(address, int) or function.get("size", 0) < MINIMUM_FUNCTION_SIZE:
                continue
            blocks = self._get_basic_blocks(binary, address)
            can_outline, _ = self._can_outline(blocks)
            if not can_outline:
                continue
            result["total_blocks"] += len(blocks)
            for block in blocks[1:]:
                result["total_chunks"] += 1
                allocated_index = self._pe_armnt_outline_movs(binary, address, block, caves, cave_index)
                if allocated_index is None:
                    continue
                cave_index = allocated_index
                result["chunks_relocated"] += 1
                result["functions_outlined"] += 1
                break
        result["average_chunks_per_function"] = (
            result["total_chunks"] / result["functions_outlined"] if result["functions_outlined"] else 0
        )
        return result

    def _apply_arm64_chunks(
        self, binary: Any, functions: list[dict[str, Any]], caves: list[CodeCave]
    ) -> dict[str, int | float]:
        result: dict[str, int | float] = {
            "functions_outlined": 0,
            "chunks_relocated": 0,
            "total_chunks": 0,
            "total_blocks": 0,
        }
        cave_index = 0
        self._relocated_ranges = []
        for function in functions:
            if result["functions_outlined"] >= self.max_functions or not random.chance(self.probability):
                continue
            address = function.get("addr")
            if not isinstance(address, int) or function.get("size", 0) < MINIMUM_FUNCTION_SIZE:
                continue
            blocks = self._get_basic_blocks(binary, address)
            can_outline, _ = self._can_outline(blocks)
            if not can_outline:
                continue
            result["total_blocks"] += len(blocks)
            branch_targets = tuple(
                sorted(
                    {
                        target
                        for block in blocks
                        for target in (block.get("jump"), block.get("fail"))
                        if isinstance(target, int)
                    }
                )
            )
            for block_index, block in enumerate(blocks[1:], start=1):
                result["total_chunks"] += 1
                chunk = self._pe_arm64_decode_block(binary, block, block_index, branch_targets)
                if chunk is None:
                    continue
                allocated_index = self._pe_arm64_outline_chunk(binary, address, chunk, caves, cave_index)
                if allocated_index is None:
                    continue
                cave_index = allocated_index
                result["chunks_relocated"] += 1
                result["functions_outlined"] += 1
                break
        result["average_chunks_per_function"] = (
            result["total_chunks"] / result["functions_outlined"] if result["functions_outlined"] else 0
        )
        return result


def calculate_chunk_layout(all_chunks: list[OutlinedChunk], alignment: int = 16) -> dict[int, int]:
    """
    Calculate layout positions for chunks.

    Args:
        all_chunks: All chunks to layout
        alignment: Alignment requirement for each chunk

    Returns:
        Dictionary mapping chunk_id to address
    """
    layout = {}
    current_addr = 0x10000

    sorted_chunks = sorted(all_chunks, key=lambda c: c.chunk_id)

    for chunk in sorted_chunks:
        chunk_size = len(chunk.instructions) * 4

        current_addr = (current_addr + alignment - 1) & ~(alignment - 1)

        layout[chunk.chunk_id] = current_addr
        current_addr += chunk_size

    return layout


def generate_interleaved_layout(functions: list[OutlinedFunction], seed: int | None = None) -> list[OutlinedChunk]:
    """
    Generate interleaved layout for chunks from multiple functions.

    Shuffles chunks from different functions together to
    make analysis harder.

    Args:
        functions: List of outlined functions
        seed: Random seed for reproducibility

    Returns:
        Interleaved list of chunks
    """
    if seed is not None:
        random.seed(seed)

    all_chunks = []
    for func in functions:
        all_chunks.extend(func.chunks)

    random.shuffle(all_chunks)
    return all_chunks
