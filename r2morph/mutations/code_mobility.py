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
from typing import Any

import r2morph.core.randomness as random
from r2morph.analysis.exception_reader import ExceptionInfoReader
from r2morph.core.constants import MINIMUM_FUNCTION_SIZE
from r2morph.mutations.base import MutationPass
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
from r2morph.relocations.cave_finder import CaveFinder

logger = logging.getLogger(__name__)

_RELATIVE_JUMP_SIZE_BYTES = 5
_SIGNED_32_MIN = -(1 << 31)
_SIGNED_32_MAX = (1 << 31) - 1
_UNWIND_SECTION_NAMES = frozenset(
    {
        ".ARM.exidx",
        ".ARM.extab",
        ".eh_frame",
        ".gcc_except_table",
        ".pdata",
        ".xdata",
        "__unwind_info",
    }
)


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
            architectures=("x86_64", "x86"),
            validators=("structural",),
            stability="experimental",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("Mach-O", "x86"),
                ("Mach-O", "x86_64"),
            ),
            notes=(
                "moves code blocks to different sections",
                "creates mobile sections at end of binary",
                "updates jumps between blocks",
                "Mach-O i386 evidence is limited to object-level emulation.",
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

                if random.random() > self.probability:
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

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply code mobility transformation.

        Relocates basic blocks to code caves, replacing originals with
        trampolines. Each relocated block ends with a jump back to the
        instruction following the original block.
        """
        self._reset_random()
        logger.info("Applying code mobility")

        functions = binary.get_functions()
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

            if not binary.write_bytes(cave_addr, original_bytes + return_jmp):
                continue

            if not binary.write_bytes(block.original_address, trampoline + nops):
                # Block copied to the cave but the redirect trampoline
                # did not get written, so the block was NOT moved. The
                # original bytes are intact; do not record a mutation
                # that did not happen.
                logger.warning(
                    "Trampoline write failed at 0x%x; block not moved, skipping record",
                    block.original_address,
                )
                continue

            self._record_mutation(
                function_address=block.original_address,
                start_address=block.original_address,
                end_address=block.original_address + block.size,
                original_bytes=original_bytes,
                mutated_bytes=trampoline + nops,
                original_disasm=disasm_text,
                mutated_disasm=f"jmp 0x{cave_addr:x} (relocated block)",
                mutation_kind="code_mobility",
            )
            blocks_moved += 1

        total_size = sum(b.size for b in interleaved_blocks)
        return {
            "blocks_moved": blocks_moved,
            "sections_created": 0,
            "avg_block_size": total_size // max(len(interleaved_blocks), 1),
        }


__all__ = [
    "CodeMobilityPass",
    "MobileBlock",
    "MobilityPlan",
    "calculate_section_offsets",
    "estimate_size_with_jumps",
]
