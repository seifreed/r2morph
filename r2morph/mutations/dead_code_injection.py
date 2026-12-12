"""Replace executable NOP padding with state-preserving register self-moves.

Only NOP runs are eligible; trap instructions and arbitrary unreachable-block
insertion are not supported.
"""

from __future__ import annotations

import logging
import math
from typing import Any

import r2morph.core.randomness as random
from r2morph.core.constants import MINIMUM_FUNCTION_SIZE
from r2morph.mutations.base import MutationPass, MutationRollbackError
from r2morph.mutations.dead_code_injection_helpers import (
    PADDING_INSTRUCTIONS as _PADDING_INSTRUCTIONS,
)
from r2morph.mutations.dead_code_injection_helpers import (
    generate_dead_code_for_size,
    is_safe_injection_point,
)
from r2morph.mutations.instruction_substitution_helpers import flags_live_at

logger = logging.getLogger(__name__)
_MAX_PADDING_REFERENCE_SCAN_BYTES = 64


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
        self._validate_configuration()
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

    def _validate_configuration(self) -> None:
        """Reject values that would make pass selection unsafe or misleading."""
        if isinstance(self.max_injections, bool) or not isinstance(self.max_injections, int) or self.max_injections < 0:
            raise ValueError("max_injections_per_function must be a non-negative integer")
        if (
            isinstance(self.probability, bool)
            or not isinstance(self.probability, (int, float))
            or not math.isfinite(self.probability)
            or not 0.0 <= self.probability <= 1.0
        ):
            raise ValueError("probability must be a finite number between 0.0 and 1.0")
        if (
            isinstance(self.min_padding_size, bool)
            or not isinstance(self.min_padding_size, int)
            or self.min_padding_size < 1
        ):
            raise ValueError("min_padding_size must be a positive integer")
        if self.code_complexity not in {"simple", "medium", "complex"}:
            raise ValueError("code_complexity must be one of: simple, medium, complex")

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

        for point in injection_points:
            point["_disassembled_bytes"] = self._disassembled_padding_bytes(instructions, point["addr"], point["size"])

        num_to_inject = min(self.max_injections, len(injection_points))
        selected_points = random.sample(injection_points, num_to_inject)

        arch_family, _ = binary.get_arch_family()
        mutations = sum(
            self._inject_at_point(binary, func_addr, instructions, arch_family, point) for point in selected_points
        )

        return mutations, len(injection_points)

    def _inject_at_point(
        self,
        binary: Any,
        func_addr: int,
        instructions: list[dict[str, Any]],
        arch_family: str,
        point: dict[str, Any],
    ) -> int:
        if random.random() >= self.probability:
            return 0

        inject_addr = point["addr"]
        # ARM replacements are flag-neutral self-MOVs; retain the x86 guard.
        if "x86" in arch_family.lower() and flags_live_at(instructions, inject_addr, arch_family):
            return 0

        prepared = self._prepare_injection(binary, func_addr, point)
        if prepared is None:
            return 0
        return int(self._apply_prepared_injection(binary, func_addr, point, prepared))

    def _prepare_injection(
        self,
        binary: Any,
        func_addr: int,
        point: dict[str, Any],
    ) -> tuple[int, int, bytes, bytes] | None:
        inject_addr = point["addr"]
        available_size = point["size"]
        disassembled_bytes = point.get("_disassembled_bytes")
        if (
            not isinstance(disassembled_bytes, bytes)
            or len(disassembled_bytes) != available_size
            or self._has_interior_references(binary, inject_addr, available_size)
        ):
            logger.debug(
                "Skipping NOP replacement at 0x%x: padding bytes or reference metadata unverified", inject_addr
            )
            return None

        dead_code = self._generate_dead_code_for_size(binary, available_size, func_addr)
        if not dead_code:
            logger.debug(
                "Could not assemble a state-preserving replacement for %d bytes at 0x%x",
                available_size,
                inject_addr,
            )
            return None

        original_window = self._read_injection_bytes(binary, inject_addr, available_size)
        if (
            original_window is None
            or len(original_window) != available_size
            or len(dead_code) > available_size
            or original_window != disassembled_bytes
        ):
            logger.debug("Skipping NOP replacement at 0x%x: original bytes changed or unreadable", inject_addr)
            return None
        original_bytes = original_window[: len(dead_code)]
        if not original_bytes or len(original_bytes) != len(dead_code):
            logger.debug("Skipping NOP replacement at 0x%x: incomplete original bytes", inject_addr)
            return None

        # Do not overwrite another mutation that changed this region after analysis.
        current_bytes = self._read_injection_bytes(binary, inject_addr, len(original_bytes))
        if current_bytes != original_bytes:
            logger.debug("Skipping NOP replacement at 0x%x: padding changed after analysis", inject_addr)
            return None

        return inject_addr, available_size, dead_code, original_bytes

    @classmethod
    def _disassembled_padding_bytes(cls, instructions: list[dict[str, Any]], address: int, size: int) -> bytes | None:
        """Return exact decoded bytes for a contiguous NOP run, or None if unproven."""
        end = address + size
        cursor = address
        decoded = bytearray()
        for instruction in instructions:
            instruction_address = instruction.get("addr", instruction.get("offset"))
            if not isinstance(instruction_address, int) or instruction_address < address or instruction_address >= end:
                continue
            instruction_size = instruction.get("size")
            encoded = instruction.get("bytes")
            if (
                instruction_address != cursor
                or isinstance(instruction_size, bool)
                or not isinstance(instruction_size, int)
                or instruction_size <= 0
                or cls._instruction_mnemonic(instruction) not in cls.PADDING_INSTRUCTIONS
            ):
                return None
            try:
                instruction_bytes = bytes.fromhex(encoded) if isinstance(encoded, str) else encoded
            except ValueError:
                return None
            if not isinstance(instruction_bytes, bytes) or len(instruction_bytes) != instruction_size:
                return None
            decoded.extend(instruction_bytes)
            cursor += instruction_size
        return bytes(decoded) if cursor == end and len(decoded) == size else None

    @staticmethod
    def _instruction_mnemonic(instruction: dict[str, Any]) -> str:
        text = instruction.get("opcode") or instruction.get("disasm") or ""
        return text.split()[0].lower() if text else ""

    @staticmethod
    def _has_interior_references(binary: Any, address: int, size: int) -> bool:
        """Return true unless xrefs prove no target enters bytes after the run start."""
        if size <= 1:
            return False
        if size > _MAX_PADDING_REFERENCE_SCAN_BYTES:
            return True
        r2 = getattr(binary, "r2", None)
        query = getattr(r2, "cmdj", None)
        if not callable(query):
            return True
        for target in range(address + 1, address + size):
            try:
                xrefs = query(f"axtj @ 0x{target:x}")
            except Exception:
                return True
            if not isinstance(xrefs, list) or xrefs:
                return True
        return False

    @staticmethod
    def _read_injection_bytes(binary: Any, address: int, size: int) -> bytes | None:
        try:
            data = binary.read_bytes(address, size)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError) as error:
            logger.debug("Dead-code preflight read failed at 0x%x: %s", address, error)
            return None
        return data if isinstance(data, bytes) else None

    def _apply_prepared_injection(
        self,
        binary: Any,
        func_addr: int,
        point: dict[str, Any],
        prepared: tuple[int, int, bytes, bytes],
    ) -> bool:
        inject_addr, available_size, dead_code, original_bytes = prepared
        mutation_checkpoint = self._create_mutation_checkpoint("dead_code")
        baseline = {}
        if self._validation_manager is not None:
            baseline = self._validation_manager.capture_structural_baseline(binary, func_addr)

        try:
            success = binary.write_bytes(inject_addr, dead_code)
            written_bytes = binary.read_bytes(inject_addr, len(dead_code)) if success else b""
        except Exception:
            self._restore_dead_code_bytes(binary, inject_addr, original_bytes, mutation_checkpoint)
            raise

        if not success or written_bytes != dead_code:
            self._restore_dead_code_bytes(binary, inject_addr, original_bytes, mutation_checkpoint)
            logger.debug("Failed to verify dead-code write at 0x%x", inject_addr)
            return False

        record = self._record_mutation(
            function_address=func_addr,
            start_address=inject_addr,
            end_address=inject_addr + len(dead_code) - 1,
            original_bytes=original_bytes,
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

        if self._validation_manager is not None:
            try:
                outcome = self._validation_manager.validate_mutation(binary, record.to_dict())
            except Exception:
                try:
                    self._restore_dead_code_bytes(binary, inject_addr, original_bytes, mutation_checkpoint)
                finally:
                    self._discard_dead_code_record(record)
                raise
            if not outcome.passed:
                try:
                    self._restore_dead_code_bytes(binary, inject_addr, original_bytes, mutation_checkpoint)
                finally:
                    self._discard_dead_code_record(record)
                if self._rollback_policy == "fail-fast":
                    raise RuntimeError("Mutation-level validation failed")
                return False

        logger.info(
            f"Replaced {len(dead_code)} bytes of NOP padding at 0x{inject_addr:x} "
            f"(available: {available_size} bytes, type: {point['type']})"
        )
        return True

    def _restore_dead_code_bytes(
        self,
        binary: Any,
        address: int,
        original_bytes: bytes,
        mutation_checkpoint: Any,
    ) -> None:
        """Restore and verify an attempted replacement, with or without a checkpoint."""
        restored = False
        if self._session is not None and mutation_checkpoint is not None:
            try:
                self._session.rollback_to(mutation_checkpoint)
                binary.reload()
                restored = binary.read_bytes(address, len(original_bytes)) == original_bytes
            except Exception as error:
                logger.warning("Dead-code session rollback failed at 0x%x: %s", address, error)

        if not restored:
            try:
                binary.write_bytes(address, original_bytes)
                restored = binary.read_bytes(address, len(original_bytes)) == original_bytes
            except Exception as error:
                logger.warning("Dead-code byte restoration failed at 0x%x: %s", address, error)

        if not restored:
            raise MutationRollbackError(f"Failed to restore dead-code mutation bytes at 0x{address:x}")

    def _discard_dead_code_record(self, record: Any) -> None:
        if self._records and self._records[-1] is record:
            self._records.pop()

    def _find_injection_points(self, instructions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Find NOP runs only when their decoded instructions are byte-contiguous."""
        injection_points: list[dict[str, Any]] = []
        run_start: int | None = None
        run_size = 0
        run_end: int | None = None

        def finish_run() -> None:
            nonlocal run_start, run_size, run_end
            if run_start is not None and run_size >= self.min_padding_size:
                injection_points.append({"addr": run_start, "size": run_size, "type": "padding"})
            run_start = None
            run_size = 0
            run_end = None

        for instruction in instructions:
            text = instruction.get("opcode") or instruction.get("disasm") or ""
            mnemonic = text.split()[0].lower() if text else ""
            address = instruction.get("addr", instruction.get("offset"))
            size = instruction.get("size")

            if (
                mnemonic not in self.PADDING_INSTRUCTIONS
                or isinstance(address, bool)
                or not isinstance(address, int)
                or address < 0
                or isinstance(size, bool)
                or not isinstance(size, int)
                or size < 1
            ):
                finish_run()
                continue

            if run_end is not None and address != run_end:
                finish_run()

            if run_start is None:
                run_start = address
            run_size += size
            run_end = address + size

        finish_run()
        return injection_points

    def _is_safe_injection_point(self, insn: dict[str, Any], instructions: list[dict[str, Any]], index: int) -> bool:
        return is_safe_injection_point(insn, instructions, index, self.PADDING_INSTRUCTIONS)

    def _generate_dead_code_for_size(self, binary: Any, max_size: int, func_addr: int) -> bytes | None:
        return generate_dead_code_for_size(binary, max_size, func_addr, self.code_complexity)
