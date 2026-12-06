"""Replace executable NOP padding with state-preserving register self-moves.

Only NOP runs are eligible; trap instructions and arbitrary unreachable-block
insertion are not supported.
"""

from __future__ import annotations

import logging
from typing import Any

import r2morph.core.randomness as random
from r2morph.core.constants import MINIMUM_FUNCTION_SIZE
from r2morph.mutations.base import MutationPass
from r2morph.mutations.dead_code_injection_helpers import (
    PADDING_INSTRUCTIONS as _PADDING_INSTRUCTIONS,
)
from r2morph.mutations.dead_code_injection_helpers import (
    find_injection_points,
    generate_dead_code_for_size,
    is_safe_injection_point,
)
from r2morph.mutations.instruction_substitution_helpers import flags_live_at

logger = logging.getLogger(__name__)


class DeadCodeInjectionPass(MutationPass):
    """
    Replaces executable NOP padding with state-preserving register self-moves.

    NOP replacements do not change register values, flags, memory, or stack.
    """

    # Instructions that are safe to overwrite (padding/dead code indicators)
    PADDING_INSTRUCTIONS = _PADDING_INSTRUCTIONS

    def __init__(self, config: dict[str, Any] | None = None):
        """
        Initialize dead code injection pass.

        Args:
            config: Configuration dictionary
        """
        super().__init__(name="DeadCodeInjection", config=config)
        self.max_injections = self.config.get("max_injections_per_function", 5)
        self.probability = self.config.get("probability", 0.4)
        self.code_complexity = self.config.get("code_complexity", "medium")
        self.min_padding_size = self.config.get("min_padding_size", 3)
        self.set_support(
            formats=("ELF", "Mach-O", "PE"),
            architectures=("x86_64", "x86", "arm64", "arm"),
            validators=("structural", "runtime"),
            stability="experimental",
            target_cells=(
                ("ELF", "x86_64"),
                ("ELF", "x86"),
                ("ELF", "arm64"),
                ("ELF", "arm"),
                ("Mach-O", "x86_64"),
                ("Mach-O", "arm64"),
                ("Mach-O", "arm"),
                ("Mach-O", "x86"),
                ("PE", "x86_64"),
                ("PE", "x86"),
                ("PE", "arm64"),
                ("PE", "arm"),
            ),
        )

    def apply(self, binary: Any) -> dict[str, Any]:
        """
        Apply dead code injection mutations.

        Args:
            binary: Any to mutate

        Returns:
            Statistics dict
        """
        self._ensure_analyzed(binary)

        logger.info("Applying dead code injection mutations")

        functions = binary.get_functions()
        total_mutations = 0
        funcs_mutated = 0
        injection_points_found = 0

        self._reset_random()

        logger.info(
            f"Dead code injection: processing {len(functions)} functions "
            f"(max {self.max_injections} injections per function, "
            f"complexity={self.code_complexity})"
        )

        for func in functions:
            if func.get("size", 0) < MINIMUM_FUNCTION_SIZE:
                continue

            mutations, points = self._inject_dead_code(binary, func)
            injection_points_found += points

            if mutations > 0:
                funcs_mutated += 1
                total_mutations += mutations

        logger.info(
            f"Dead code injection complete: {total_mutations} injections "
            f"in {funcs_mutated} functions ({injection_points_found} candidate points found)"
        )

        return {
            "mutations_applied": total_mutations,
            "functions_mutated": funcs_mutated,
            "injection_points_found": injection_points_found,
            "total_functions": len(functions),
            "code_complexity": self.code_complexity,
        }

    def _inject_dead_code(self, binary: Any, func: dict[str, Any]) -> tuple[int, int]:
        """
        Inject dead code in a function.

        Finds safe injection points (padding regions or after unconditional jumps)
        and replaces them with generated dead code sequences.

        Args:
            binary: Any instance
            func: Function dict

        Returns:
            Tuple of (mutations_applied, injection_points_found)
        """
        func_addr = func.get("offset", func.get("addr", 0))
        mutations = 0

        try:
            instructions = binary.get_function_disasm(func_addr)
        except (ValueError, OSError, BrokenPipeError, RuntimeError) as e:
            logger.debug(f"Failed to get disasm for function at 0x{func_addr:x}: {e}")
            return 0, 0

        if not instructions:
            return 0, 0

        injection_points = self._find_injection_points(instructions)

        if not injection_points:
            return 0, 0

        num_to_inject = min(self.max_injections, len(injection_points))
        selected_points = random.sample(injection_points, num_to_inject)

        arch_family, _ = binary.get_arch_family()

        for point in selected_points:
            if random.random() > self.probability:
                continue

            inject_addr = point["addr"]
            available_size = point["size"]

            # ARM replacements are flag-neutral self-MOVs; retain the x86 guard.
            if "x86" in arch_family.lower() and flags_live_at(instructions, inject_addr, arch_family):
                continue

            dead_code = self._generate_dead_code_for_size(binary, available_size, func_addr)

            if not dead_code:
                logger.debug(
                    "Could not assemble a state-preserving replacement for %d bytes at 0x%x",
                    available_size,
                    inject_addr,
                )
                continue

            original_bytes = binary.read_bytes(inject_addr, available_size)
            if not original_bytes:
                # Cannot read the bytes we would overwrite: we can
                # neither confirm this is safe padding nor record an
                # accurate original. The old code fabricated
                # b"\x90" * available_size, producing a false mutation
                # record and writing dead code over an unverified
                # region. Fail safe: skip this injection point.
                logger.debug(
                    "Skipping NOP replacement at 0x%x: original bytes unreadable",
                    inject_addr,
                )
                continue

            mutation_checkpoint = self._create_mutation_checkpoint("dead_code")
            baseline = {}
            if self._validation_manager is not None:
                baseline = self._validation_manager.capture_structural_baseline(binary, func_addr)

            success = binary.write_bytes(inject_addr, dead_code)

            if success:
                record = self._record_mutation(
                    function_address=func_addr,
                    start_address=inject_addr,
                    end_address=inject_addr + len(dead_code) - 1,
                    original_bytes=original_bytes[: len(dead_code)],
                    mutated_bytes=dead_code,
                    original_disasm=f"padding ({len(dead_code)} bytes)",
                    mutated_disasm=f"state-preserving padding replacement ({len(dead_code)} bytes)",
                    mutation_kind="dead_code_injection",
                    metadata={
                        "injection_point_type": point["type"],
                        "available_size": available_size,
                        "structural_baseline": baseline,
                    },
                )

                if self._validate_mutation_or_rollback(binary, record, mutation_checkpoint):
                    continue

                logger.info(
                    f"Replaced {len(dead_code)} bytes of NOP padding at 0x{inject_addr:x} "
                    f"(available: {available_size} bytes, type: {point['type']})"
                )
                mutations += 1
            else:
                logger.debug(f"Failed to write dead code at 0x{inject_addr:x}")

        return mutations, len(injection_points)

    def _find_injection_points(self, instructions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return find_injection_points(instructions, self.min_padding_size, self.PADDING_INSTRUCTIONS)

    def _is_safe_injection_point(self, insn: dict[str, Any], instructions: list[dict[str, Any]], index: int) -> bool:
        return is_safe_injection_point(insn, instructions, index, self.PADDING_INSTRUCTIONS)

    def _generate_dead_code_for_size(self, binary: Any, max_size: int, func_addr: int) -> bytes | None:
        return generate_dead_code_for_size(binary, max_size, func_addr, self.code_complexity)
